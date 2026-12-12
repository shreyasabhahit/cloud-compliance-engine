from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import httpx
from celery.exceptions import SoftTimeLimitExceeded

from app.celery_app import celery_app
from app.db.init_db import recover_orphaned_scans
from app.db.models import ApiIntegration, ComplianceScan, resolve_scan_display_name
from app.db.session import SessionLocal
from app.services.compliance_engine import ComplianceEngine
from app.services.rag_ingest import ingest_scan_findings
from app.services.schedule_utils import calculate_next_scan_at

FAST_SCAN_PROVIDERS = {"vmware", "vsphere"}


def get_scan_routing(provider_name: str) -> Tuple[str, int, int]:
    """Return (queue_name, soft_time_limit, time_limit) based on provider scan weight."""
    if (provider_name or "").lower() in FAST_SCAN_PROVIDERS:
        return "scans.fast", 120, 150
    return "scans.heavy", 900, 960


def enqueue_compliance_scan(scan_id: int, provider_name: str) -> str:
    """Put a scan job ticket into Redis (scans.fast or scans.heavy) and return the Celery task ID."""
    queue_name, soft_limit, hard_limit = get_scan_routing(provider_name)
    async_result = run_compliance_scan.apply_async(
        args=[scan_id],
        queue=queue_name,
        soft_time_limit=soft_limit,
        time_limit=hard_limit,
    )
    return async_result.id


@celery_app.task(name="app.tasks.scan_tasks.ping_worker")
def ping_worker(message: str = "hello") -> None:
    """Minimal no-op test task to verify Redis -> Celery worker round-trip."""
    print(f"[CELERY TEST] Worker processed ping_worker message='{message}' at {datetime.now(timezone.utc).isoformat()}")


@celery_app.task(
    name="app.tasks.scan_tasks.sync_scan_to_rag",
    bind=True,
    max_retries=2,
    soft_time_limit=180,
    time_limit=210,
)
def sync_scan_to_rag(self, scan_id: int) -> Dict[str, Any]:
    """Incrementally sync a COMPLETED scan's findings into Qdrant using content_hash delta skip."""
    try:
        stats = ingest_scan_findings(scan_id=scan_id, batch_size=32)
        print(
            f"[RAG SYNC] Scan #{scan_id} synced -> total={stats['total']} "
            f"embedded={stats['embedded']} skipped={stats['skipped']} ({stats['elapsed_ms']}ms)"
        )
        return stats
    except (ConnectionError, TimeoutError, httpx.HTTPError) as exc:
        if self.request.retries < self.max_retries:
            countdown = 15 * (2 ** self.request.retries)
            raise self.retry(exc=exc, countdown=countdown)
        raise


def _enqueue_rag_sync_if_completed(scan_id: int) -> None:
    """Queue async Qdrant vector sync only if the scan finished with COMPLETED status."""
    db = SessionLocal()
    try:
        scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
        is_completed = bool(scan and scan.status == "COMPLETED")
    finally:
        db.close()

    if is_completed:
        try:
            sync_scan_to_rag.apply_async(args=[scan_id], queue="scans.heavy")
        except Exception as exc:
            print(f"[WARN] Could not queue RAG sync for Scan #{scan_id}: {exc}")


@celery_app.task(
    name="app.tasks.scan_tasks.run_compliance_scan",
    soft_time_limit=900,
    time_limit=960,
)
def run_compliance_scan(scan_id: int) -> None:
    """Worker entrypoint: executes ComplianceEngine.run_scan_job and triggers async RAG sync."""
    try:
        ComplianceEngine.run_scan_job(scan_id)
        _enqueue_rag_sync_if_completed(scan_id)
    except SoftTimeLimitExceeded:
        db = SessionLocal()
        try:
            scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
            if scan and scan.status != "COMPLETED":
                scan.status = "FAILED"
                scan.error_message = "Scan timed out: worker soft time limit exceeded."
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
        finally:
            db.close()


@celery_app.task(name="app.tasks.scan_tasks.check_due_scans")
def check_due_scans() -> int:
    """
    Periodic Celery Beat task (every 60s): checks integrations whose next_scan_at <= NOW(),
    avoids overlapping in-flight runs, advances next_scan_at, and dispatches scans to Celery.
    """
    db = SessionLocal()
    now = datetime.now(timezone.utc)
    to_enqueue: List[Tuple[int, str, str]] = []

    try:
        due_integrations = (
            db.query(ApiIntegration)
            .filter(
                ApiIntegration.is_schedule_enabled == True,
                ApiIntegration.next_scan_at.isnot(None),
                ApiIntegration.next_scan_at <= now,
            )
            .with_for_update(skip_locked=True)
            .all()
        )

        for integration in due_integrations:
            next_at = calculate_next_scan_at(
                integration.scan_schedule,
                is_enabled=True,
                from_time=now,
            )
            integration.next_scan_at = next_at
            if next_at is None:
                integration.is_schedule_enabled = False
                continue

            if not ComplianceEngine.is_provider_supported(integration.provider_name):
                continue

            in_flight = (
                db.query(ComplianceScan.id)
                .filter(
                    ComplianceScan.integration_id == integration.integration_id,
                    ComplianceScan.status.in_(["QUEUED", "RUNNING"]),
                )
                .first()
            )
            if in_flight:
                print(
                    f"[SCHEDULER] Skipping '{integration.name}': a compliance scan is already active."
                )
                continue

            scan_name = resolve_scan_display_name(f"{integration.name} (Scheduled)", now)
            scan = ComplianceScan(
                integration_id=integration.integration_id,
                integration_name=integration.name,
                scan_name=scan_name,
                provider_name=integration.provider_name.lower(),
                user_id=integration.user_id,
                status="QUEUED",
                target_frameworks=None,
                created_at=now,
            )
            db.add(scan)
            db.flush()
            to_enqueue.append((scan.id, integration.provider_name, scan_name))

        db.commit()
    except Exception as exc:
        db.rollback()
        print(f"[SCHEDULER ERROR] Failed during scheduled scan check: {exc}")
        return 0
    finally:
        db.close()

    dispatched = 0
    for scan_id, provider_name, scan_name in to_enqueue:
        try:
            enqueue_compliance_scan(scan_id, provider_name)
            print(f"[SCHEDULER] Queued scheduled scan '{scan_name}' ({provider_name}).")
            dispatched += 1
        except Exception as exc:
            err_db = SessionLocal()
            try:
                failed = err_db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
                if failed:
                    failed.status = "FAILED"
                    failed.error_message = f"Scheduler failed to enqueue scan to Redis: {exc}"
                    failed.completed_at = datetime.now(timezone.utc)
                    err_db.commit()
            finally:
                err_db.close()

    return dispatched


@celery_app.task(name="app.tasks.scan_tasks.cleanup_stale_scans")
def cleanup_stale_scans() -> int:
    """Periodic Beat reaper that marks scans stuck past SCAN_ORPHAN_TIMEOUT_MINUTES as FAILED."""
    return recover_orphaned_scans()
