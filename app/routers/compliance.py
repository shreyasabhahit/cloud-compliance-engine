from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Tuple
import io
import os
import csv
import json
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query, Response
from fastapi.responses import StreamingResponse, HTMLResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.session import get_db
from app.db.models import ApiIntegration, ComplianceScan, ComplianceReport, ComplianceMuteRule, ComplianceRemediation, User, resolve_scan_display_name
from app.db.schemas import (
    TriggerScanRequest, MuteRequestPayload, UnmuteRequestPayload,
    ScanHistoryItemResponse, ComplianceDashboardOverviewResponse,
    ThreatScoreResponse, CheckFindingsResponse, RiskSeverityResponse,
    ResourceInventoryResponse, MajorGapItem, SeverityBreakdownItem,
    ResourceInventoryItem
)
from app.auth.dependencies import get_current_active_user
from app.services.compliance_engine import (
    ComplianceEngine, OpenStackComplianceScanner,
    VMwareComplianceScanner, AWSComplianceScanner
)
from app.services.compliance_standards_seeder import get_standards_for_provider

api_router = APIRouter(prefix="/api/v1/compliance", tags=["Compliance Management"])
router = api_router  # Alias for backward-compatible imports


def _reevaluate_latest_scan_report(db: Session, integration_id: int):
    """Re-evaluates latest completed scan report for an integration to apply active mute rules instantly."""
    latest_scan = db.query(ComplianceScan).filter(
        ComplianceScan.integration_id == integration_id,
        ComplianceScan.status == "COMPLETED"
    ).order_by(ComplianceScan.created_at.desc()).first()

    if not latest_scan:
        return

    report_record = db.query(ComplianceReport).filter(
        ComplianceReport.scan_id == latest_scan.id
    ).first()

    if not report_record or not report_record.native_findings_data:
        return

    try:
        native_findings = OpenStackComplianceScanner.decompress_json(report_record.native_findings_data)
        if not native_findings or not isinstance(native_findings, list):
            return

        active_mutes = db.query(ComplianceMuteRule).filter(
            ComplianceMuteRule.integration_id == integration_id,
            ComplianceMuteRule.is_active == True
        ).all()
        muted_rules_map = {f"{m.check_id}:{m.resource_id}": m for m in active_mutes}

        provider = (latest_scan.provider_name or "").lower()
        if provider in ["vsphere", "vmware"]:
            scanner = VMwareComplianceScanner(db, target_framework_ids=latest_scan.target_frameworks)
        elif provider == "aws":
            scanner = AWSComplianceScanner(db, target_framework_ids=latest_scan.target_frameworks)
        else:
            scanner = OpenStackComplianceScanner(db, target_framework_ids=latest_scan.target_frameworks)

        updated_report = scanner.evaluate_compliance(native_findings, muted_rules_map=muted_rules_map)
        report_record.report_data = scanner.compress_json(updated_report)

        summary = updated_report.get("summary", {})
        latest_scan.total_checks = summary.get("total_checks_evaluated", latest_scan.total_checks)
        latest_scan.passed_checks = summary.get("total_checks_passed", latest_scan.passed_checks)
        latest_scan.failed_checks = summary.get("total_checks_failed", latest_scan.failed_checks)
        latest_scan.muted_checks = summary.get("total_checks_muted", 0)
        latest_scan.overall_compliance_score = updated_report.get("overall_compliance_score", latest_scan.overall_compliance_score)
        latest_scan.overall_framework_score = updated_report.get("overall_framework_score", latest_scan.overall_framework_score)
        latest_scan.overall_strict_score = updated_report.get("overall_strict_score", latest_scan.overall_strict_score)

        db.commit()
    except Exception as e:
        print(f"[WARN] Failed to re-evaluate scan report on mute: {e}")


def _parse_timestamp_query(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        clean_str = ts_str.replace("Z", "+00:00")
        return datetime.fromisoformat(clean_str)
    except Exception:
        try:
            return datetime.strptime(ts_str[:10], "%Y-%m-%d")
        except Exception:
            return None


def _get_available_timestamps_for_integration(db: Session, integration_id: int, user_id: Optional[int] = None) -> List[Dict[str, Any]]:
    query = db.query(ComplianceScan).filter(
        ComplianceScan.integration_id == integration_id,
        ComplianceScan.status == "COMPLETED",
    )
    if user_id:
        query = query.filter(ComplianceScan.user_id == user_id)

    completed_scans = query.order_by(ComplianceScan.created_at.desc()).all()

    timestamps = []
    for s in completed_scans:
        timestamps.append({
            "scan_id": s.id,
            "scan_uuid": s.scan_uuid,
            "timestamp": s.completed_at or s.created_at,
            "created_at": s.created_at,
            "completed_at": s.completed_at,
            "overall_compliance_score": s.overall_compliance_score,
            "target_frameworks": s.target_frameworks,
        })
    return timestamps


def _get_scan_report_data(
    db: Session,
    scan_id: Optional[int] = None,
    integration_id: Optional[int] = None,
    timestamp: Optional[str] = None,
    user_id: Optional[int] = None,
) -> Dict[str, Any]:
    query = db.query(ComplianceScan)
    if user_id:
        query = query.filter(ComplianceScan.user_id == user_id)
    if integration_id and integration_id > 0:
        query = query.filter(ComplianceScan.integration_id == integration_id)

    parsed_ts = _parse_timestamp_query(timestamp)
    if parsed_ts:
        query = query.filter(ComplianceScan.created_at <= parsed_ts)
        if scan_id and scan_id > 0:
            scan = query.filter(ComplianceScan.id == scan_id).first()
        else:
            scan = query.order_by(ComplianceScan.created_at.desc()).first()
    elif scan_id and scan_id > 0:
        scan = query.filter(ComplianceScan.id == scan_id).first()
    else:
        scan = query.order_by(ComplianceScan.created_at.desc()).first()

    if not scan:
        raise HTTPException(status_code=404, detail=f"Compliance scan (id={scan_id}, integration={integration_id}) not found.")

    report_record = db.query(ComplianceReport).filter(ComplianceReport.scan_id == scan.id).first()

    framework_cards = []
    if report_record and report_record.report_data:
        full_report = OpenStackComplianceScanner.decompress_json(report_record.report_data)
        frameworks = full_report.get("frameworks", [])

        for fw in frameworks:
            framework_cards.append({
                "id": fw.get("id"),
                "name": fw.get("name"),
                "version": fw.get("version"),
                "category": fw.get("category"),
                "description": fw.get("description"),
                "score": fw.get("score"),
                "strict_requirement_score": fw.get("strict_requirement_score"),
                "summary": fw.get("summary", {}),
            })

    report_timestamp = report_record.created_at if (report_record and hasattr(report_record, "created_at") and report_record.created_at) else (scan.completed_at or scan.created_at)
    available_timestamps = _get_available_timestamps_for_integration(db, scan.integration_id, user_id=user_id)

    return {
        "scan_id": scan.id,
        "scan_uuid": scan.scan_uuid,
        "integration_id": scan.integration_id,
        "integration_name": scan.integration_name,
        "provider_name": scan.provider_name,
        "user_id": scan.user_id,
        "status": scan.status,
        "overall_compliance_score": scan.overall_compliance_score,
        "overall_framework_score": scan.overall_framework_score,
        "overall_strict_score": scan.overall_strict_score,
        "top_stat_bar": {
            "total_checks_evaluated": scan.total_checks,
            "total_checks_passed": scan.passed_checks,
            "total_checks_failed": scan.failed_checks,
            "total_requirements": scan.total_requirements,
            "passed_requirements": scan.passed_requirements,
            "failed_requirements": scan.failed_requirements,
        },
        "frameworks": framework_cards,
        "error_message": scan.error_message,
        "created_at": scan.created_at,
        "completed_at": scan.completed_at,
        "timestamp": report_timestamp,
        "available_timestamps": available_timestamps,
    }


def _get_framework_detail_data(
    db: Session,
    framework_id: str,
    scan_id: Optional[int] = None,
    integration_id: Optional[int] = None,
    timestamp: Optional[str] = None,
    user_id: Optional[int] = None,
) -> Dict[str, Any]:
    query = db.query(ComplianceScan)
    if user_id:
        query = query.filter(ComplianceScan.user_id == user_id)
    if integration_id and integration_id > 0:
        query = query.filter(ComplianceScan.integration_id == integration_id)

    parsed_ts = _parse_timestamp_query(timestamp)
    if parsed_ts:
        query = query.filter(ComplianceScan.created_at <= parsed_ts)
        if scan_id and scan_id > 0:
            scan = query.filter(ComplianceScan.id == scan_id).first()
        else:
            scan = query.order_by(ComplianceScan.created_at.desc()).first()
    elif scan_id and scan_id > 0:
        scan = query.filter(ComplianceScan.id == scan_id).first()
    else:
        scan = query.order_by(ComplianceScan.created_at.desc()).first()

    if not scan:
        raise HTTPException(status_code=404, detail=f"Compliance scan (id={scan_id}, integration={integration_id}) not found.")

    report_record = db.query(ComplianceReport).filter(ComplianceReport.scan_id == scan.id).first()
    if not report_record or not report_record.report_data:
        raise HTTPException(status_code=404, detail="Compliance report data not found.")

    full_report = OpenStackComplianceScanner.decompress_json(report_record.report_data)
    frameworks = full_report.get("frameworks", [])

    target_fw = next((fw for fw in frameworks if fw.get("id", "").lower() == framework_id.lower()), None)
    if not target_fw:
        raise HTTPException(status_code=404, detail=f"Framework with ID '{framework_id}' not found in scan report.")

    active_mutes = db.query(ComplianceMuteRule).filter(
        ComplianceMuteRule.integration_id == scan.integration_id,
        ComplianceMuteRule.is_active == True,
    ).all()
    muted_map = {f"{m.check_id}:{m.resource_id}": m for m in active_mutes}

    enriched_requirements = []
    checks_passed = 0
    checks_failed = 0
    checks_muted = 0

    for req in target_fw.get("requirements", []):
        eval_checks = req.get("evaluated_checks", [])
        enriched_checks = []

        for c in eval_checks:
            c_id = c.get("check_id")
            r_id = c.get("resource_id", "global")
            key = f"{c_id}:{r_id}"

            mute_rule = (
                muted_map.get(key)
                or muted_map.get(f"{c_id}:*")
                or muted_map.get(f"{c_id}:ALL")
            )
            is_muted = bool(mute_rule or c.get("status") == "MUTED")

            status = "MUTED" if is_muted else c.get("status", "FAIL")
            mute_reason = getattr(mute_rule, "reason", None) or c.get("mute_reason")
            mute_description = getattr(mute_rule, "description", None) or c.get("mute_description")

            if is_muted:
                checks_muted += 1
            elif status == "PASS":
                checks_passed += 1
            elif status == "FAIL":
                checks_failed += 1

            enriched_checks.append({
                "check_id": c_id,
                "status": status,
                "is_muted": is_muted,
                "mute_reason": mute_reason,
                "mute_description": mute_description,
                "resource_id": r_id,
                "resource_name": c.get("resource_name", r_id),
                "resource_type": c.get("resource_type", "Resource"),
                "reason": c.get("reason", ""),
            })

        req_copy = dict(req)
        req_copy["evaluated_checks"] = enriched_checks
        enriched_requirements.append(req_copy)

    summary = dict(target_fw.get("summary", {}))
    summary["checks_passed"] = checks_passed
    summary["checks_failed"] = checks_failed
    summary["checks_muted"] = checks_muted

    report_timestamp = report_record.created_at if (report_record and hasattr(report_record, "created_at") and report_record.created_at) else (scan.completed_at or scan.created_at)
    available_timestamps = _get_available_timestamps_for_integration(db, scan.integration_id, user_id=user_id)

    return {
        "scan_id": scan.id,
        "integration_id": scan.integration_id,
        "integration_name": scan.integration_name,
        "provider_name": scan.provider_name,
        "user_id": scan.user_id,
        "framework_id": target_fw.get("id"),
        "framework_name": target_fw.get("name"),
        "version": target_fw.get("version"),
        "category": target_fw.get("category"),
        "description": target_fw.get("description"),
        "score": target_fw.get("score"),
        "strict_requirement_score": target_fw.get("strict_requirement_score"),
        "summary": summary,
        "requirements": enriched_requirements,
        "timestamp": report_timestamp,
        "available_timestamps": available_timestamps,
    }


def _map_resource_category(resource_type: str, control_family: str, check_id: str) -> str:
    combined = f"{resource_type} {control_family} {check_id}".lower()
    if any(k in combined for k in ["iam", "user", "keystone", "role", "account", "login", "password", "lockout", "mfa"]):
        return "IAM"
    elif any(k in combined for k in ["storage", "datastore", "volume", "cinder", "snapshot", "disk"]):
        return "Storage"
    elif any(k in combined for k in ["compute", "vm", "virtualmachine", "hostsystem", "esxi", "nova", "instance", "ec2"]):
        return "Compute"
    elif any(k in combined for k in ["monitoring", "syslog", "audit", "ntp", "log", "cloudtrail", "cloudwatch"]):
        return "Monitoring"
    elif any(k in combined for k in ["network", "switch", "router", "subnet", "vnic", "port", "vpc", "securitygroup"]):
        return "Network"
    elif any(k in combined for k in ["container", "image", "glance", "docker"]):
        return "Container-image"
    else:
        return "Security"


def _compute_dashboard_metrics(
    db: Session,
    user_id: Optional[int] = None,
    integration_id: Optional[int] = None,
    provider_name: Optional[str] = None,
) -> Dict[str, Any]:
    category_order = ["Security", "Monitoring", "Storage", "IAM", "Container-image", "Compute", "Network"]

    query = db.query(ComplianceScan.integration_id).filter(ComplianceScan.status == "COMPLETED")
    if user_id:
        query = query.filter(ComplianceScan.user_id == user_id)
    if integration_id:
        query = query.filter(ComplianceScan.integration_id == integration_id)
    if provider_name:
        query = query.filter(ComplianceScan.provider_name == provider_name.lower())

    distinct_ids = [r[0] for r in query.distinct().all()]

    if not distinct_ids:
        empty_inv = [
            {"category": c, "total_resources": 0, "fail_findings": 0, "pass_findings": 0, "new_fail_findings": 0, "new_pass_findings": 0}
            for c in category_order
        ]
        return {
            "user_id": user_id,
            "integration_id": integration_id,
            "provider_name": provider_name,
            "scanned_integrations_count": 0,
            "threat_score": {
                "threat_score": 0.0,
                "status_label": "No Scans Found",
                "severity_weighted_score": 0.0,
                "raw_pass_percentage": 0.0,
                "scanned_integrations_count": 0,
                "major_gaps": [],
            },
            "check_findings": {
                "total_findings": 0,
                "pass_findings": 0,
                "fail_findings": 0,
                "muted_findings": 0,
                "new_pass_findings": 0,
                "new_fail_findings": 0,
            },
            "risk_severity": {
                "total_findings": 0,
                "severities": [
                    {"severity": "critical", "total_count": 0, "pass_count": 0, "fail_count": 0, "percentage": 0.0},
                    {"severity": "high", "total_count": 0, "pass_count": 0, "fail_count": 0, "percentage": 0.0},
                    {"severity": "medium", "total_count": 0, "pass_count": 0, "fail_count": 0, "percentage": 0.0},
                    {"severity": "low", "total_count": 0, "pass_count": 0, "fail_count": 0, "percentage": 0.0},
                    {"severity": "info", "total_count": 0, "pass_count": 0, "fail_count": 0, "percentage": 0.0},
                ]
            },
            "resource_inventory": empty_inv,
            "last_scanned_at": None,
        }

    total_checks = 0
    passed_checks = 0
    failed_checks = 0
    muted_checks = 0

    severity_counts = {
        "critical": {"total_count": 0, "pass_count": 0, "fail_count": 0},
        "high": {"total_count": 0, "pass_count": 0, "fail_count": 0},
        "medium": {"total_count": 0, "pass_count": 0, "fail_count": 0},
        "low": {"total_count": 0, "pass_count": 0, "fail_count": 0},
        "info": {"total_count": 0, "pass_count": 0, "fail_count": 0},
    }

    resource_cat_stats = {
        c: {"resources": set(), "pass": 0, "fail": 0, "new_fail": 0, "new_pass": 0}
        for c in category_order
    }

    major_gaps_raw = []
    latest_timestamps = []

    for integ_id in distinct_ids:
        scans_query = db.query(ComplianceScan).filter(
            ComplianceScan.integration_id == integ_id,
            ComplianceScan.status == "COMPLETED"
        )
        if user_id:
            scans_query = scans_query.filter(ComplianceScan.user_id == user_id)

        scans = scans_query.order_by(ComplianceScan.created_at.desc()).limit(2).all()

        if not scans:
            continue

        latest_scan = scans[0]

        if latest_scan.completed_at:
            latest_timestamps.append(latest_scan.completed_at)

        total_checks += (latest_scan.total_checks or 0)
        passed_checks += (latest_scan.passed_checks or 0)
        failed_checks += (latest_scan.failed_checks or 0)
        muted_checks += (latest_scan.muted_checks or 0)

        report_record = db.query(ComplianceReport).filter(ComplianceReport.scan_id == latest_scan.id).first()
        if report_record and report_record.report_data:
            full_report = OpenStackComplianceScanner.decompress_json(report_record.report_data)
            for fw in full_report.get("frameworks", []):
                for req in fw.get("requirements", []):
                    sev = (req.get("severity") or "medium").lower()
                    if sev in ["informational", "information"]:
                        sev = "info"
                    if sev not in severity_counts:
                        sev = "medium"

                    c_family = req.get("control_family", "General")
                    eval_checks = req.get("evaluated_checks", [])

                    if eval_checks:
                        for c in eval_checks:
                            st = (c.get("status") or "FAIL").upper()
                            c_id = c.get("check_id") or req.get("id")
                            r_id = c.get("resource_id") or c.get("resource_name") or "global"
                            r_type = c.get("resource_type") or latest_scan.provider_name

                            severity_counts[sev]["total_count"] += 1
                            cat = _map_resource_category(r_type, c_family, c_id)
                            resource_cat_stats[cat]["resources"].add(r_id)

                            if st == "PASS":
                                severity_counts[sev]["pass_count"] += 1
                                resource_cat_stats[cat]["pass"] += 1
                            elif st == "FAIL":
                                severity_counts[sev]["fail_count"] += 1
                                resource_cat_stats[cat]["fail"] += 1

                    if req.get("status") == "failed":
                        major_gaps_raw.append({
                            "id": req.get("id"),
                            "title": req.get("title"),
                            "description": req.get("description"),
                            "severity": req.get("severity", "medium"),
                            "control_family": c_family,
                            "provider_name": latest_scan.provider_name,
                            "integration_id": latest_scan.integration_id,
                            "integration_name": latest_scan.integration_name,
                            "failed_checks_count": sum(1 for c in eval_checks if c.get("status") == "FAIL"),
                        })

    raw_pass_pct = round((passed_checks / max(total_checks, 1)) * 100, 2)
    threat_score_val = round(100.0 - raw_pass_pct, 2)
    status_label = "Secure" if threat_score_val <= 15 else ("Moderate Risk" if threat_score_val <= 40 else ("High Risk" if threat_score_val <= 70 else "Critical Risk"))

    severities_list = []
    all_findings_count = sum(s["total_count"] for s in severity_counts.values())
    for s_name in ["critical", "high", "medium", "low", "info"]:
        s_data = severity_counts[s_name]
        pct = round((s_data["total_count"] / max(all_findings_count, 1)) * 100, 1)
        severities_list.append({
            "severity": s_name,
            "total_count": s_data["total_count"],
            "pass_count": s_data["pass_count"],
            "fail_count": s_data["fail_count"],
            "percentage": pct,
        })

    inventory_list = []
    for cat in category_order:
        stats = resource_cat_stats[cat]
        inventory_list.append({
            "category": cat,
            "total_resources": len(stats["resources"]),
            "fail_findings": stats["fail"],
            "pass_findings": stats["pass"],
            "new_fail_findings": 0,
            "new_pass_findings": 0,
        })

    last_scanned = max(latest_timestamps) if latest_timestamps else None

    return {
        "user_id": user_id,
        "integration_id": integration_id,
        "provider_name": provider_name,
        "scanned_integrations_count": len(distinct_ids),
        "threat_score": {
            "threat_score": threat_score_val,
            "status_label": status_label,
            "severity_weighted_score": threat_score_val,
            "raw_pass_percentage": raw_pass_pct,
            "scanned_integrations_count": len(distinct_ids),
            "major_gaps": major_gaps_raw[:10],
        },
        "check_findings": {
            "total_findings": total_checks,
            "pass_findings": passed_checks,
            "fail_findings": failed_checks,
            "muted_findings": muted_checks,
            "new_pass_findings": 0,
            "new_fail_findings": 0,
        },
        "risk_severity": {
            "total_findings": all_findings_count,
            "severities": severities_list,
        },
        "resource_inventory": inventory_list,
        "last_scanned_at": last_scanned,
    }


# ==============================================================================
# USER-SPECIFIC COMPLIANCE ROUTES (/api/v1/compliance/...)
# ==============================================================================

@api_router.post("/scans", response_model=Dict[str, Any])
@api_router.post("/scans/trigger", response_model=Dict[str, Any])
def trigger_scan_v1(
    payload: TriggerScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Trigger a live security compliance scan for a registered cloud integration."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == payload.integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()

    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found.")

    if not ComplianceEngine.is_provider_supported(integration.provider_name):
        raise HTTPException(
            status_code=400,
            detail=f"Security compliance auditing is not yet supported for '{integration.provider_name}'."
        )

    resolved_frameworks = payload.framework_ids
    if payload.framework_ids:
        from app.services.compliance_standards_seeder import get_standards_for_provider
        provider_standards = get_standards_for_provider(db, integration.provider_name, active_only=True)
        valid_ids = {fw["id"] for fw in provider_standards}
        matched_ids = [fid for fid in payload.framework_ids if fid in valid_ids]
        if not matched_ids:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"None of the requested frameworks {payload.framework_ids} apply to provider "
                    f"'{integration.provider_name}'. Leave framework_ids empty/null to run all active frameworks."
                ),
            )
        resolved_frameworks = matched_ids

    now = datetime.now(timezone.utc)
    resolved_scan_name = resolve_scan_display_name(integration.name, now, payload.scan_name)
    scan = ComplianceScan(
        integration_id=integration.integration_id,
        integration_name=integration.name,
        scan_name=resolved_scan_name,
        provider_name=integration.provider_name.lower(),
        user_id=current_user.user_id,
        status="QUEUED",
        target_frameworks=resolved_frameworks,
        created_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    task_id = None
    if settings.CELERY_ENABLED:
        from app.tasks.scan_tasks import enqueue_compliance_scan

        try:
            task_id = enqueue_compliance_scan(scan.id, integration.provider_name)
        except Exception as exc:
            scan.status = "FAILED"
            scan.error_message = f"Failed to queue scan on Redis broker: {exc}"
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            raise HTTPException(
                status_code=503,
                detail="Background task queue (Redis) is currently unavailable. Please retry shortly.",
            )
    else:
        background_tasks.add_task(ComplianceEngine.run_scan_job, scan.id)

    return {
        "status": "QUEUED",
        "message": f"Compliance scan '{scan.display_name}' queued successfully.",
        "scan_id": scan.id,
        "scan_uuid": scan.scan_uuid,
        "scan_name": scan.display_name,
        "task_id": task_id,
        "provider_name": integration.provider_name,
        "target_frameworks": payload.framework_ids or "ALL",
    }


@api_router.get("/scans", response_model=List[ScanHistoryItemResponse])
@api_router.get("/scans/history", response_model=List[ScanHistoryItemResponse])
def get_scan_history_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    all_users: bool = Query(False, description="Superadmin only: list scans for all users"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List historical scan runs with optional filters for current user."""
    query = db.query(ComplianceScan)
    if current_user.role != "superadmin" or not all_users:
        query = query.filter(ComplianceScan.user_id == current_user.user_id)
    if integration_id:
        query = query.filter(ComplianceScan.integration_id == integration_id)
    if provider_name:
        query = query.filter(ComplianceScan.provider_name == provider_name.lower())
    return query.order_by(ComplianceScan.created_at.desc()).offset(offset).limit(limit).all()


@api_router.get("/scans/{scan_id}", response_model=Dict[str, Any])
def get_scan_report_v1(
    scan_id: int,
    timestamp: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get scan overview and framework scorecards for a specific scan."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    return _get_scan_report_data(db, scan_id=scan_id, timestamp=timestamp, user_id=uid)


@api_router.get("/scans/{scan_id}/framework/{framework_id}", response_model=Dict[str, Any])
def get_framework_detail_v1(
    scan_id: int,
    framework_id: str,
    timestamp: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get detailed requirement checks and asset findings for a single framework."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    return _get_framework_detail_data(db, framework_id=framework_id, scan_id=scan_id, timestamp=timestamp, user_id=uid)


@api_router.get("/scan/{integration_id}", response_model=Dict[str, Any])
@api_router.get("/scans/integration/{integration_id}", response_model=Dict[str, Any])
def get_integration_latest_scan_v1(
    integration_id: int,
    timestamp: Optional[str] = Query(None),
    scan_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get latest completed scan report for an integration."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    return _get_scan_report_data(db, scan_id=scan_id, integration_id=integration_id, timestamp=timestamp, user_id=uid)


@api_router.get("/scan/{integration_id}/framework/{framework_id}", response_model=Dict[str, Any])
@api_router.get("/scans/integration/{integration_id}/framework/{framework_id}", response_model=Dict[str, Any])
def get_integration_framework_v1(
    integration_id: int,
    framework_id: str,
    timestamp: Optional[str] = Query(None),
    scan_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get framework details for latest completed scan of an integration."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    return _get_framework_detail_data(db, framework_id=framework_id, scan_id=scan_id, integration_id=integration_id, timestamp=timestamp, user_id=uid)


_VMWARE_SCG_META_CACHE: Optional[Dict[str, Dict[str, Any]]] = None


def _get_vmware_scg_metadata() -> Dict[str, Dict[str, Any]]:
    """Loads and caches official VMware SCG 8.0 metadata (Action Needed, Is Default, PowerCLI Remediation, etc.)."""
    global _VMWARE_SCG_META_CACHE
    if _VMWARE_SCG_META_CACHE is not None:
        return _VMWARE_SCG_META_CACHE
    path = os.path.join(settings.CONFIG_DIR, "vmware_scg_8_standards.json")
    mapping: Dict[str, Dict[str, Any]] = {}
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for fw in data.get("frameworks", []):
                for req in fw.get("requirements", []):
                    if req.get("id"):
                        mapping[req["id"]] = req
    except Exception as e:
        print(f"[WARN] Failed loading VMware SCG metadata cache: {e}")
    _VMWARE_SCG_META_CACHE = mapping
    return _VMWARE_SCG_META_CACHE


def is_guided_remediation(
    rule_id: str,
    setting_location: str = "",
    config_param: str = "",
    target_type: str = "",
    provider_name: str = "",
) -> bool:
    """
    Identifies whether a control requires human administrator intervention vs automated 1-click fix.
    """
    AUTOMATED_OPENSTACK_CHECKS = {
        "compute_instance_locked_status_enabled",
        "compute_instance_metadata_sensitive_data",
        "image_protected_status_enabled",
        "image_not_publicly_visible",
        "networking_admin_state_down",
        "networking_security_group_allows_ssh_from_internet",
        "networking_security_group_allows_rdp_from_internet",
        "networking_security_group_allows_all_ingress_from_internet",
        "networking_security_group_allows_all_egress",
        "networking_port_security_disabled",
        "networking_subnet_dhcp_disabled",
        "blockstorage_volume_backup_exists",
        "blockstorage_volume_metadata_sensitive_data",
        "blockstorage_snapshot_metadata_sensitive_data",
        "objectstorage_container_metadata_sensitive_data",
        "objectstorage_container_acl_not_globally_shared",
        "objectstorage_container_public_read_acl_disabled",
        "objectstorage_container_listing_disabled",
        "objectstorage_container_write_acl_restricted",
        "objectstorage_container_sync_not_enabled",
        "objectstorage_container_versioning_enabled",
    }
    if rule_id in AUTOMATED_OPENSTACK_CHECKS:
        return False
    if (provider_name or "").lower() == "openstack" or rule_id.startswith((
        "blockstorage_", "compute_instance_", "image_", "networking_", "objectstorage_", "identity_"
    )):
        return True

    GUIDED_RULE_IDS = {
        "esxi-8.account-dcui",
        "esxi-8.account-vpxuser",
        "esxi-8.ad-auth-proxy",
        "esxi-8.annotations-welcomemessage",
        "esxi-8.entropy",
        "esxi-8.etc-issue",
        "esxi-8.firewall-incoming-default",
        "esxi-8.firewall-restrict-access",
        "esxi-8.iscsi-mutual-chap",
        "esxi-8.key-persistence",
        "esxi-8.lockdown-exception-users",
        "esxi-8.lockdown-mode",
        "esxi-8.logs-audit-persistent",
        "esxi-8.logs-filter",
        "esxi-8.logs-persistent",
        "esxi-8.logs-remote",
        "esxi-8.network-vgt",
        "esxi-8.secureboot",
        "esxi-8.secureboot-enforcement",
        "esxi-8.ssh-fips",
        "esxi-8.ssh-fips-ciphers",
        "esxi-8.ssh-gateway-ports",
        "esxi-8.ssh-host-based-auth",
        "esxi-8.ssh-idle-timeout-count",
        "esxi-8.ssh-idle-timeout-interval",
        "esxi-8.ssh-login-banner",
        "esxi-8.ssh-rhosts",
        "esxi-8.timekeeping-sources",
        "esxi-8.tls-profile",
        "esxi-8.tpm-configuration",
        "esxi-8.tpm-present",
        "esxi-8.updates",
        "esxi-8.vib-acceptance-level-supported",
        "esxi-8.vmk-management",
        "guest-8.secure-boot",
        "guest-8.tools-updates",
        "guest-8.virtual-hardware",
        "vm-8.dvfilter",
        "vm-8.efi-boot-types",
        "vm-8.pci-passthrough",
        "vm-8.remove-unnecessary-devices",
        "vm-8.transparentpagesharing-inter-vm-enabled",
    }
    if rule_id in GUIDED_RULE_IDS:
        return True
    AUTOMATED_VCENTER_RULES = {
        "vcenter-8.events-remote-logging",
        "vcenter-8.logs-level-global",
        "vcenter-8.vpxuser-rotation",
        "vcenter-8.network-reject-forged-transmit-dvportgroup",
        "vcenter-8.network-reject-mac-changes-dvportgroup",
        "vcenter-8.network-reject-promiscuous-mode-dvportgroup",
        "vcenter-8.network-reset-port",
        "vcenter-8.network-restrict-discovery-protocol",
        "vcenter-8.network-restrict-port-level-overrides",
        "vcenter-8.network-mac-learning",
        "vcenter-8.network-restrict-netflow-usage",
    }
    if rule_id in AUTOMATED_VCENTER_RULES:
        return False
    if rule_id.startswith("guest-8.") or rule_id.startswith("vcenter-8.") or rule_id.startswith("vsan-8."):
        return True
    # Native VM settings (encryption, logging, console locks, timeouts) are fully automated
    if rule_id.startswith("vm-8."):
        return False
    loc_clean = (setting_location or "").lower()
    if any(k in loc_clean for k in [
        "compare", "esxcli", "esxi shell", "tools.conf", "authentication",
        "firewall", "iscsi", "sso", "vami", "storage policies",
        "port group", "vmkernel", "vm status", "vm compatibility"
    ]):
        return True
    return False


def _resolve_all_findings_for_scan(db: Session, target_scan: ComplianceScan):
    """Parses scan report data and resolves accurate findings, partitions, and host attributions."""
    report_record = db.query(ComplianceReport).filter(ComplianceReport.scan_id == target_scan.id).first()
    if not report_record or not report_record.report_data:
        return [], {}, [], {
            "total": 0, "passed": 0, "failed": 0, "muted": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0
        }, []

    full_report = OpenStackComplianceScanner.decompress_json(report_record.report_data)
    frameworks = full_report.get("frameworks", [])

    # Check if target_scan is the latest completed scan for this integration
    is_recent_scan = False
    remediated_map = {}
    if target_scan.integration_id:
        latest_scan = (
            db.query(ComplianceScan)
            .filter(
                ComplianceScan.integration_id == target_scan.integration_id,
                ComplianceScan.status == "COMPLETED",
            )
            .order_by(ComplianceScan.created_at.desc())
            .first()
        )
        if latest_scan and latest_scan.id == target_scan.id:
            is_recent_scan = True
            active_rems = (
                db.query(ComplianceRemediation)
                .filter(
                    ComplianceRemediation.integration_id == target_scan.integration_id,
                    ComplianceRemediation.status == "VERIFIED",
                )
                .all()
            )
            for r in active_rems:
                remediated_map[f"{r.control_id}:{r.resource_id}"] = r
                if r.resource_name:
                    remediated_map[f"{r.control_id}:{r.resource_name}"] = r

    # Check provider type
    pname = (target_scan.provider_name or "").lower()
    is_vmware = pname in ["vmware", "vsphere", "vcsa"]
    is_aws = pname == "aws"
    is_openstack = pname == "openstack"

    # Discover actual ESXi host name for VMware scans if available
    discovered_esxi_host = None
    for fw in frameworks:
        for req in fw.get("requirements", []):
            for c in req.get("evaluated_checks", []):
                r_type = (c.get("resource_type") or "").lower()
                r_name = c.get("resource_name") or ""
                if ("hostsystem" in r_type or "host" in r_type) and "vcenter" not in r_name.lower() and "vcsa" not in r_name.lower():
                    discovered_esxi_host = r_name
                    break
            if discovered_esxi_host:
                break
        if discovered_esxi_host:
            break

    all_findings = []
    res_types_set = set()
    seen_os_findings: Dict[tuple, Dict[str, Any]] = {}
    _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    for fw in frameworks:
        fw_id = fw.get("id")
        fw_name = fw.get("name")
        scg_meta_map = _get_vmware_scg_metadata()
        for req in fw.get("requirements", []):
            rule_id = req.get("id")
            scg_meta = scg_meta_map.get(rule_id, {})
            title = req.get("title") or scg_meta.get("title") or rule_id
            description = req.get("description") or scg_meta.get("description", "")
            severity_val = (req.get("severity") or "medium").lower()
            if severity_val in ["informational", "information"]:
                severity_val = "info"
            control_family = req.get("control_family", "General")
            remediation = req.get("remediation") or scg_meta.get("powercli_remediation", "")
            powercli = req.get("powercli_assessment") or scg_meta.get("powercli_assessment", "")
            powercli_remediation = req.get("powercli_remediation") or scg_meta.get("powercli_remediation", "")
            config_param = req.get("config_param") or scg_meta.get("config_param", "")
            default_val = req.get("default_value") or scg_meta.get("default_value", "")
            baseline_val = req.get("baseline_value") or scg_meta.get("baseline_value", "")
            target_type = req.get("target_type") or scg_meta.get("target_type", "")
            setting_location = req.get("setting_location") or scg_meta.get("setting_location", "")
            action_needed = req.get("action_needed") or scg_meta.get("action_needed", "")
            is_default_label = req.get("is_default_label") or scg_meta.get("is_default_label", "")
            is_default = req.get("is_default") if "is_default" in req else scg_meta.get("is_default")
            potential_impact = req.get("potential_impact") or scg_meta.get("potential_impact", "")
            disa_stig_id = req.get("disa_stig_id") or scg_meta.get("disa_stig_id", "")
            pci_dss_id = req.get("pci_dss_id") or scg_meta.get("pci_dss_id", "")
            vcf_compatible = req.get("vcf_compatible") if "vcf_compatible" in req else scg_meta.get("vcf_compatible", True)

            eval_checks = req.get("evaluated_checks", [])
            if not eval_checks:
                if is_openstack and req.get("status") == "not_found":
                    continue
                eval_checks = [{
                    "check_id": rule_id,
                    "status": "PASS" if req.get("status") == "passed" else "FAIL",
                    "resource_id": target_scan.integration_name,
                    "resource_name": target_scan.integration_name,
                    "resource_type": target_type or target_scan.provider_name,
                    "reason": f"Audit rule {rule_id} status: {req.get('status')}",
                }]

            for c in eval_checks:
                raw_type = c.get("resource_type") or target_type or "Resource"
                clean_type = raw_type.split("::")[-1] if "::" in raw_type else raw_type

                c_res_name = c.get("resource_name") or c.get("resource_id", "global")
                c_res_id = c.get("resource_id", "global")

                # If this is an ESXi rule, but was labeled as vCenter by legacy fallback, attribute to the actual ESXi host
                if (is_vmware or rule_id.startswith("esxi-")) and rule_id.startswith("esxi-") and ("vcenter" in c_res_name.lower() or "vcsa" in c_res_name.lower()):
                    if discovered_esxi_host:
                        c_res_name = discovered_esxi_host
                        c_res_id = discovered_esxi_host
                        clean_type = "HostSystem"
                elif (is_vmware or rule_id.startswith("vsan-")) and rule_id.startswith("vsan-") and ("vcenter" in c_res_name.lower() or "vcsa" in c_res_name.lower()):
                    c_res_name = "vSAN Datastore / Cluster"
                    c_res_id = "vsan_cluster"
                    clean_type = "vSAN"

                res_types_set.add(clean_type)

                check_status = (c.get("status") or "FAIL").upper()
                is_muted = c.get("is_muted", False) or check_status == "MUTED"
                final_status = "MUTED" if is_muted else check_status

                check_id_val = c.get("check_id") or rule_id
                effective_control_id = check_id_val if is_openstack else rule_id
                fw_ref = f"{fw_id}:{rule_id}"

                if is_openstack:
                    dedup_key = (check_id_val, str(c_res_id))
                    existing = seen_os_findings.get(dedup_key)
                    if existing is not None:
                        if fw_ref not in existing["framework_refs_list"]:
                            existing["framework_refs_list"].append(fw_ref)
                            existing["framework_refs"] = ", ".join(existing["framework_refs_list"])
                        if _sev_rank.get(severity_val, 0) > _sev_rank.get(existing["severity"], 0):
                            existing["severity"] = severity_val
                        continue

                is_remediated = False
                rem_id = None
                if is_recent_scan and not is_muted:
                    rem_rec = (
                        remediated_map.get(f"{effective_control_id}:{c_res_id}")
                        or remediated_map.get(f"{effective_control_id}:{c_res_name}")
                        or remediated_map.get(f"{rule_id}:{c_res_id}")
                        or remediated_map.get(f"{rule_id}:{c_res_name}")
                    )
                    if rem_rec:
                        final_status = "PASS"
                        is_remediated = True
                        rem_id = rem_rec.id

                is_guided = is_guided_remediation(
                    effective_control_id,
                    req.get("setting_location", ""),
                    config_param,
                    target_type,
                    provider_name=pname,
                )
                rem_mode = "guided" if is_guided else "automated"

                finding_uid = (
                    f"{target_scan.id}_{check_id_val}_{c_res_id}"
                    if is_openstack
                    else (
                        f"{target_scan.id}_{rule_id}_{check_id_val}_{c_res_id}"
                        if check_id_val != rule_id
                        else f"{target_scan.id}_{rule_id}_{c_res_id}"
                    )
                )

                item_dict = {
                    "finding_id": finding_uid,
                    "scan_id": target_scan.id,
                    "scan_date": target_scan.completed_at or target_scan.created_at,
                    "integration_id": target_scan.integration_id,
                    "integration_name": target_scan.integration_name,
                    "provider_name": target_scan.provider_name,
                    "framework_id": fw_id,
                    "framework_name": fw_name,
                    "framework_refs_list": [fw_ref],
                    "framework_refs": fw_ref,
                    "rule_id": check_id_val if is_openstack else rule_id,
                    "check_id": check_id_val,
                    "title": check_id_val.replace("_", " ").title() if is_openstack else title,
                    "description": f"{description} (Mapped controls: {fw_ref})" if is_openstack else description,
                    "severity": severity_val,
                    "control_family": control_family,
                    "status": final_status,
                    "is_muted": is_muted,
                    "is_remediated": is_remediated,
                    "remediation_id": rem_id,
                    "remediation_mode": rem_mode,
                    "is_automated": not is_guided,
                    "mute_reason": c.get("mute_reason"),
                    "mute_description": c.get("mute_description"),
                    "resource_id": c_res_id,
                    "resource_name": c_res_name,
                    "resource_type": clean_type,
                    "raw_resource_type": raw_type,
                    "reason": c.get("reason", ""),
                    "remediation": remediation,
                    "powercli_assessment": powercli,
                    "powercli_remediation": powercli_remediation,
                    "config_param": config_param,
                    "default_value": default_val,
                    "baseline_value": baseline_val,
                    "setting_location": setting_location,
                    "action_needed": action_needed,
                    "is_default": is_default,
                    "is_default_label": is_default_label,
                    "potential_impact": potential_impact,
                    "disa_stig_id": disa_stig_id,
                    "pci_dss_id": pci_dss_id,
                    "vcf_compatible": vcf_compatible,
                }
                if is_openstack:
                    seen_os_findings[dedup_key] = item_dict
                all_findings.append(item_dict)

    if is_openstack:
        for item in all_findings:
            refs = item.pop("framework_refs_list", [])
            if refs:
                base_desc = item.get("description", "").rsplit(" (Mapped controls:", 1)[0]
                item["description"] = f"{base_desc} (Mapped controls: {', '.join(refs)})" if base_desc else f"Mapped controls: {', '.join(refs)}"

    # Provider Standard Partitions
    if not is_vmware:
        is_vmware = any(f.get("rule_id", "").startswith(("vm-", "guest-", "esxi-", "vcenter-", "vsan-", "dvs-")) for f in all_findings)
    if not is_aws:
        is_aws = any(f.get("rule_id", "").startswith("cis-aws-") for f in all_findings)
    if not is_openstack:
        is_openstack = any(f.get("rule_id", "").startswith("openstack-") for f in all_findings)

    if is_vmware:
        cat_map = {
            "all": {"id": "all", "name": "All", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "vm": {"id": "vm", "name": "VM", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "esxi": {"id": "esxi", "name": "ESXi", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "vcenter": {"id": "vcenter", "name": "vCenter", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "vsan": {"id": "vsan", "name": "vSAN", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "network": {"id": "network", "name": "Network", "total": 0, "passed": 0, "failed": 0, "muted": 0},
        }
    elif is_aws:
        cat_map = {
            "all": {"id": "all", "name": "All", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "iam": {"id": "iam", "name": "IAM & Identity", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "compute": {"id": "compute", "name": "EC2 / Compute", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "storage": {"id": "storage", "name": "S3 & Storage", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "network": {"id": "network", "name": "VPC & Network", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "database": {"id": "database", "name": "RDS & Databases", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "monitoring": {"id": "monitoring", "name": "Audit & Logging", "total": 0, "passed": 0, "failed": 0, "muted": 0},
        }
    elif is_openstack:
        cat_map = {
            "all": {"id": "all", "name": "All", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "compute": {"id": "compute", "name": "Nova / Compute", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "host": {"id": "host", "name": "Hypervisors", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "identity": {"id": "identity", "name": "Keystone / IAM", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "network": {"id": "network", "name": "Neutron / Network", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "storage": {"id": "storage", "name": "Cinder / Storage", "total": 0, "passed": 0, "failed": 0, "muted": 0},
        }
    else:
        cat_map = {
            "all": {"id": "all", "name": "All", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "compute": {"id": "compute", "name": "Compute", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "host": {"id": "host", "name": "Hosts", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "network": {"id": "network", "name": "Network", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "management": {"id": "management", "name": "Management", "total": 0, "passed": 0, "failed": 0, "muted": 0},
            "storage": {"id": "storage", "name": "Storage", "total": 0, "passed": 0, "failed": 0, "muted": 0},
        }

    for f in all_findings:
        rt = f["resource_type"].lower()
        rule_id = f.get("rule_id", "").lower()
        fam = f.get("control_family", "").lower()

        if is_vmware:
            if rule_id.startswith(("vm-", "guest-")) or "virtual machine" in fam or any(c in rt for c in ["virtualmachine", "vm"]):
                cid = "vm"
            elif "vsan" in rule_id or "vsan" in fam or any(c in rt for c in ["vsan", "datastore"]):
                cid = "vsan"
            elif rule_id.startswith("esxi-") or "esxi" in fam or any(c in rt for c in ["hostsystem", "esxi", "host"]):
                cid = "esxi"
            elif rule_id.startswith("dvs-") or any(c in rt for c in ["portgroup", "network", "dvs", "switch"]):
                cid = "network"
            elif rule_id.startswith("vcenter-") or "vcenter" in fam or any(c in rt for c in ["vcenter", "vcsa"]):
                cid = "vcenter"
            elif "network" in fam:
                cid = "network"
            else:
                cid = "vcenter"
        elif is_aws:
            if any(c in rt for c in ["iam", "user", "role", "policy", "credential", "root"]):
                cid = "iam"
            elif any(c in rt for c in ["ec2", "instance", "ami", "ebs"]):
                cid = "compute"
            elif any(c in rt for c in ["s3", "bucket", "storage"]):
                cid = "storage"
            elif any(c in rt for c in ["vpc", "subnet", "securitygroup", "network", "route"]):
                cid = "network"
            elif any(c in rt for c in ["rds", "database", "dynamodb"]):
                cid = "database"
            elif any(c in rt for c in ["cloudtrail", "cloudwatch", "logging", "audit", "config"]):
                cid = "monitoring"
            else:
                cid = "compute"
        elif is_openstack:
            if any(c in rt for c in ["nova", "server", "instance"]):
                cid = "compute"
            elif any(c in rt for c in ["hypervisor", "host"]):
                cid = "host"
            elif any(c in rt for c in ["keystone", "identity", "user", "role", "project"]):
                cid = "identity"
            elif any(c in rt for c in ["neutron", "network", "port", "router", "security_group"]):
                cid = "network"
            elif any(c in rt for c in ["cinder", "volume", "snapshot", "swift", "container"]):
                cid = "storage"
            else:
                cid = "compute"
        else:
            if any(c in rt for c in ["virtualmachine", "vm", "instance", "ec2"]):
                cid = "compute"
            elif any(c in rt for c in ["host", "esxi", "hypervisor", "node"]):
                cid = "host"
            elif any(c in rt for c in ["portgroup", "network", "dvs", "switch", "router", "vpc", "subnet"]):
                cid = "network"
            elif any(c in rt for c in ["vsan", "storage", "cinder", "volume", "disk", "datastore"]):
                cid = "storage"
            elif any(c in rt for c in ["vcenter", "keystone", "iam", "auth", "sso"]):
                cid = "management"
            else:
                cid = "management"

        f["category_id"] = cid
        f["category_name"] = cat_map.get(cid, {}).get("name", cid.upper())

        cat_map["all"]["total"] += 1
        if cid in cat_map:
            cat_map[cid]["total"] += 1
            if f["status"] == "PASS":
                cat_map[cid]["passed"] += 1
            elif f["status"] == "FAIL":
                cat_map[cid]["failed"] += 1
            elif f["status"] == "MUTED":
                cat_map[cid]["muted"] += 1

        if f["status"] == "PASS":
            cat_map["all"]["passed"] += 1
        elif f["status"] == "FAIL":
            cat_map["all"]["failed"] += 1
        elif f["status"] == "MUTED":
            cat_map["all"]["muted"] += 1

    active_categories = [c for c in cat_map.values() if c["total"] > 0 or c["id"] == "all"]

    total_count = len(all_findings)
    passed_count = sum(1 for f in all_findings if f["status"] == "PASS")
    failed_count = sum(1 for f in all_findings if f["status"] == "FAIL")
    muted_count = sum(1 for f in all_findings if f["status"] == "MUTED")

    summary = {
        "total": total_count,
        "passed": passed_count,
        "failed": failed_count,
        "muted": muted_count,
        "critical": sum(1 for f in all_findings if f["severity"] == "critical" and f["status"] == "FAIL"),
        "high": sum(1 for f in all_findings if f["severity"] == "high" and f["status"] == "FAIL"),
        "medium": sum(1 for f in all_findings if f["severity"] == "medium" and f["status"] == "FAIL"),
        "low": sum(1 for f in all_findings if f["severity"] == "low" and f["status"] == "FAIL"),
        "info": sum(1 for f in all_findings if f["severity"] == "info" and f["status"] == "FAIL"),
    }

    return all_findings, cat_map, active_categories, summary, sorted(list(res_types_set))


def _filter_findings_list(
    all_findings: List[Dict[str, Any]],
    category: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    resource_type: Optional[str] = None,
    search: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Filters a findings list by category, severity, status, resource type, and text search."""
    category = None if (category is None or hasattr(category, 'default')) else str(category)
    severity = None if (severity is None or hasattr(severity, 'default')) else str(severity)
    status = None if (status is None or hasattr(status, 'default')) else str(status)
    resource_type = None if (resource_type is None or hasattr(resource_type, 'default')) else str(resource_type)
    search = None if (search is None or hasattr(search, 'default')) else str(search)

    filtered = all_findings
    if category and category.lower() not in ["all", "all partitions"]:
        cat_low = category.lower()
        valid_cats = {cat_low}
        if cat_low in ["vm", "compute"]:
            valid_cats = {"vm", "compute"}
        elif cat_low in ["esxi", "host"]:
            valid_cats = {"esxi", "host"}
        elif cat_low in ["vcenter", "management"]:
            valid_cats = {"vcenter", "management"}
        elif cat_low in ["vsan", "storage"]:
            valid_cats = {"vsan", "storage"}
        elif cat_low in ["network", "networking"]:
            valid_cats = {"network", "networking"}

        filtered = [f for f in filtered if f.get("category_id") in valid_cats]

    if severity and severity.upper() != "ALL":
        sev_low = severity.lower()
        filtered = [f for f in filtered if f["severity"] == sev_low]

    if status and status.upper() != "ALL":
        stat_up = status.upper()
        filtered = [f for f in filtered if f["status"] == stat_up]

    if resource_type and resource_type.upper() != "ALL":
        rt_low = resource_type.lower()
        filtered = [f for f in filtered if rt_low in f["resource_type"].lower() or rt_low in f.get("raw_resource_type", "").lower()]

    if search:
        s_terms = search.lower().split()
        def matches_search(f):
            combined = f"{f['rule_id']} {f.get('check_id', '')} {f.get('framework_refs', '')} {f['title']} {f['description']} {f['resource_name']} {f['resource_id']} {f['control_family']} {f['reason']}".lower()
            return all(term in combined for term in s_terms)
        filtered = [f for f in filtered if matches_search(f)]

    return filtered


def _generate_executive_audit_html(
    target_scan: ComplianceScan,
    summary: Dict[str, Any],
    categories: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    drift_data: Optional[Dict[str, Any]] = None,
) -> str:
    """Generates an executive-grade, printable HTML compliance report."""
    score = target_scan.overall_compliance_score or 0
    score_color = "#10b981" if score >= 70 else ("#f59e0b" if score >= 50 else "#ef4444")
    total_checks = summary.get("total", len(findings))
    passed_checks = summary.get("passed", 0)
    failed_checks = summary.get("failed", 0)
    muted_checks = summary.get("muted", 0)
    pass_rate = round((passed_checks / max(1, total_checks)) * 100, 1)

    pname = (target_scan.provider_name or "Cloud").upper()
    iname = target_scan.integration_name or "Infrastructure Target"
    scan_dt = target_scan.completed_at or target_scan.created_at or datetime.now()
    date_str = scan_dt.strftime("%B %d, %Y at %I:%M %p UTC") if hasattr(scan_dt, "strftime") else str(scan_dt)

    # Build Configuration Drift & Baseline Posture Section
    drift_section_html = ""
    if drift_data:
        has_prev = drift_data.get("has_previous_scan", False)
        if not has_prev:
            drift_section_html = """
            <div class="section" style="background: #f8fafc;">
                <div class="section-title">
                    <span>Configuration Drift & Posture Velocity</span>
                    <span style="font-size: 11px; background: #e0e7ff; color: #3730a3; padding: 2px 8px; border-radius: 4px; font-weight: 700;">INITIAL BENCHMARK</span>
                </div>
                <div style="padding: 16px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; font-size: 12px; color: #475569;">
                    🏛️ <strong>Initial Benchmark Established:</strong> This is the initial baseline audit for this environment. Future audit reports will automatically calculate configuration drift (regressions, fixes, and asset scope additions) relative to this scan.
                </div>
            </div>
            """
        else:
            prev_scan_info = drift_data.get("previous_scan", {})
            p_name = prev_scan_info.get("scan_name") or prev_scan_info.get("integration_name") or "Baseline Run"
            p_score = prev_scan_info.get("score", 0)
            is_imm = prev_scan_info.get("is_immediate_previous", False)
            is_bench = prev_scan_info.get("is_initial_benchmark", False)
            badge_label = "⚡ IMMEDIATE PRIOR SCAN" if is_imm else ("🏛️ BENCHMARK BASELINE" if is_bench else f"📜 {p_name}")
            badge_bg = "#fef3c7" if is_imm else ("#e0e7ff" if is_bench else "#f1f5f9")
            badge_color = "#92400e" if is_imm else ("#3730a3" if is_bench else "#475569")

            sum_data = drift_data.get("summary", {})
            reg_count = sum_data.get("regressions_count", 0)
            rem_count = sum_data.get("remediated_count", 0)
            delta = sum_data.get("score_delta", 0.0)
            delta_str = f"+{delta}%" if delta > 0 else f"{delta}%"
            delta_color = "#10b981" if delta > 0 else ("#ef4444" if delta < 0 else "#64748b")
            new_res_count = sum_data.get("new_resources_count", 0)
            new_res_list = sum_data.get("new_resources", [])

            reg_table = ""
            if reg_count > 0:
                reg_rows = ""
                for r in drift_data.get("regressions", []):
                    reg_rows += f"""
                    <tr>
                        <td style="padding: 8px 10px; border-bottom: 1px solid #fee2e2;">
                            <span style="background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 10px;">REGRESSION</span>
                        </td>
                        <td style="padding: 8px 10px; font-family: monospace; font-weight: 700; color: #b91c1c; border-bottom: 1px solid #fee2e2;">{r.get('rule_id')}</td>
                        <td style="padding: 8px 10px; font-weight: 600; color: #1e293b; border-bottom: 1px solid #fee2e2;">{r.get('title')}</td>
                        <td style="padding: 8px 10px; border-bottom: 1px solid #fee2e2;">{r.get('resource_name')} <span style="color: #64748b; font-size: 10px;">({r.get('resource_type')})</span></td>
                        <td style="padding: 8px 10px; font-family: monospace; font-size: 10px; color: #475569; border-bottom: 1px solid #fee2e2;">{r.get('reason')}</td>
                    </tr>
                    """
                reg_table = f"""
                <div style="margin-top: 14px;">
                    <div style="font-weight: 700; color: #b91c1c; font-size: 12px; margin-bottom: 6px;">
                        ⚠️ Regressed Security Controls ({reg_count} degraded from PASS ➔ FAIL):
                    </div>
                    <table style="border: 1px solid #fecaca; border-radius: 8px; overflow: hidden; background: #fffaf0;">
                        <thead>
                            <tr style="background: #fee2e2;">
                                <th style="width: 100px;">Change</th>
                                <th style="width: 140px;">Rule ID</th>
                                <th>Security Control</th>
                                <th>Affected Asset</th>
                                <th>Observed Drift Reason</th>
                            </tr>
                        </thead>
                        <tbody>
                            {reg_rows}
                        </tbody>
                    </table>
                </div>
                """

            rem_table = ""
            if rem_count > 0:
                rem_rows = ""
                for rm in drift_data.get("remediated", []):
                    rem_rows += f"""
                    <tr>
                        <td style="padding: 8px 10px; border-bottom: 1px solid #d1fae5;">
                            <span style="background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 10px;">REMEDIATED</span>
                        </td>
                        <td style="padding: 8px 10px; font-family: monospace; font-weight: 700; color: #047857; border-bottom: 1px solid #d1fae5;">{rm.get('rule_id')}</td>
                        <td style="padding: 8px 10px; font-weight: 600; color: #1e293b; border-bottom: 1px solid #d1fae5;">{rm.get('title')}</td>
                        <td style="padding: 8px 10px; border-bottom: 1px solid #d1fae5;">{rm.get('resource_name')} <span style="color: #64748b; font-size: 10px;">({rm.get('resource_type')})</span></td>
                        <td style="padding: 8px 10px; font-family: monospace; font-size: 10px; color: #047857; border-bottom: 1px solid #d1fae5;">PASS: Verified compliant</td>
                    </tr>
                    """
                rem_table = f"""
                <div style="margin-top: 14px;">
                    <div style="font-weight: 700; color: #047857; font-size: 12px; margin-bottom: 6px;">
                        ✓ Remediated Security Controls ({rem_count} fixed from FAIL ➔ PASS):
                    </div>
                    <table style="border: 1px solid #a7f3d0; border-radius: 8px; overflow: hidden; background: #f0fdf4;">
                        <thead>
                            <tr style="background: #d1fae5;">
                                <th style="width: 100px;">Change</th>
                                <th style="width: 140px;">Rule ID</th>
                                <th>Security Control</th>
                                <th>Target Asset</th>
                                <th>Status Transition</th>
                            </tr>
                        </thead>
                        <tbody>
                            {rem_rows}
                        </tbody>
                    </table>
                </div>
                """

            new_res_banner = ""
            if new_res_count > 0:
                new_res_banner = f"""
                <div style="margin-top: 12px; padding: 10px 14px; background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 8px; font-size: 12px; color: #0369a1;">
                    🆕 <strong>Scope Expansion (+{new_res_count} New Assets Discovered):</strong> {', '.join(new_res_list)} were introduced into this environment since baseline "{p_name}".
                </div>
                """

            zero_drift_banner = ""
            if reg_count == 0 and rem_count == 0:
                zero_drift_banner = f"""
                <div style="margin-top: 12px; padding: 12px 16px; background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 8px; font-size: 12px; color: #065f46;">
                    🛡️ <strong>Zero Configuration Drift Detected:</strong> All evaluated controls on existing assets match the configuration state of baseline "{p_name}". No security controls were degraded.
                </div>
                """

            drift_section_html = f"""
            <div class="section" style="background: #ffffff;">
                <div class="section-title">
                    <span>Configuration Drift & Posture Velocity</span>
                    <span style="font-size: 11px; background: {badge_bg}; color: {badge_color}; padding: 3px 9px; border-radius: 6px; font-weight: 700;">{badge_label}</span>
                </div>
                <p style="font-size: 12px; color: #64748b; margin-bottom: 14px;">
                    Benchmarked against <strong>{p_name}</strong> ({p_score}% compliance score) to detect unauthorized configuration changes and verify fixes.
                </p>

                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 14px;">
                    <div style="background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; padding: 12px; text-align: center;">
                        <div style="font-size: 10px; font-weight: 700; color: #b91c1c; text-transform: uppercase;">New Regressions</div>
                        <div style="font-size: 20px; font-weight: 800; color: #b91c1c; margin-top: 2px;">{reg_count}</div>
                    </div>
                    <div style="background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 8px; padding: 12px; text-align: center;">
                        <div style="font-size: 10px; font-weight: 700; color: #047857; text-transform: uppercase;">Remediated Controls</div>
                        <div style="font-size: 20px; font-weight: 800; color: #047857; margin-top: 2px;">{rem_count}</div>
                    </div>
                    <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; text-align: center;">
                        <div style="font-size: 10px; font-weight: 700; color: #64748b; text-transform: uppercase;">Posture Velocity</div>
                        <div style="font-size: 20px; font-weight: 800; color: {delta_color}; margin-top: 2px;">{delta_str}</div>
                    </div>
                    <div style="background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 8px; padding: 12px; text-align: center;">
                        <div style="font-size: 10px; font-weight: 700; color: #0369a1; text-transform: uppercase;">Scope Change</div>
                        <div style="font-size: 20px; font-weight: 800; color: #0369a1; margin-top: 2px;">+{new_res_count} Assets</div>
                    </div>
                </div>

                {new_res_banner}
                {zero_drift_banner}
                {reg_table}
                {rem_table}
            </div>
            """

    cat_rows = ""
    for cat in categories:
        if cat["id"] == "all":
            continue
        c_rate = round((cat["passed"] / max(1, cat["total"])) * 100, 1)
        c_color = "#10b981" if c_rate >= 70 else ("#f59e0b" if c_rate >= 50 else "#ef4444")
        cat_rows += f"""
        <tr>
            <td style="padding: 10px 14px; font-weight: 600; color: #1e293b; border-bottom: 1px solid #f1f5f9;">{cat['name']}</td>
            <td style="padding: 10px 14px; text-align: center; color: #475569; border-bottom: 1px solid #f1f5f9;">{cat['total']}</td>
            <td style="padding: 10px 14px; text-align: center; color: #10b981; font-weight: 600; border-bottom: 1px solid #f1f5f9;">{cat['passed']}</td>
            <td style="padding: 10px 14px; text-align: center; color: #ef4444; font-weight: 600; border-bottom: 1px solid #f1f5f9;">{cat['failed']}</td>
            <td style="padding: 10px 14px; text-align: right; border-bottom: 1px solid #f1f5f9;">
                <span style="font-weight: 700; color: {c_color}; margin-right: 8px;">{c_rate}%</span>
                <div style="background: #e2e8f0; border-radius: 9999px; height: 6px; width: 80px; display: inline-block; vertical-align: middle; overflow: hidden;">
                    <div style="background: {c_color}; height: 100%; width: {c_rate}%;"></div>
                </div>
            </td>
        </tr>
        """

    findings_rows = ""
    for idx, f in enumerate(findings[:800], 1):
        stat = f.get("status", "FAIL")
        stat_badge = (
            '<span style="background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 10px;">PASS</span>'
            if stat == "PASS" else
            ('<span style="background: #fffbeb; color: #b45309; border: 1px solid #fde68a; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 10px;">MUTED</span>'
             if stat == "MUTED" else
             '<span style="background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 10px;">FAIL</span>')
        )
        sev = (f.get("severity") or "medium").lower()
        sev_colors = {
            "critical": ("#991b1b", "#fee2e2", "#fca5a5"),
            "high": ("#c2410c", "#ffedd5", "#fdba74"),
            "medium": ("#b45309", "#fef3c7", "#fde68a"),
            "low": ("#1e40af", "#dbeafe", "#93c5fd"),
            "info": ("#334155", "#f1f5f9", "#cbd5e1"),
        }
        text_c, bg_c, bord_c = sev_colors.get(sev, ("#334155", "#f1f5f9", "#cbd5e1"))
        sev_badge = f'<span style="background: {bg_c}; color: {text_c}; border: 1px solid {bord_c}; padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 9px; text-transform: uppercase;">{sev}</span>'

        findings_rows += f"""
        <tr>
            <td style="padding: 8px 10px; color: #94a3b8; font-size: 11px; text-align: center; border-bottom: 1px solid #f1f5f9;">{idx}</td>
            <td style="padding: 8px 10px; text-align: center; border-bottom: 1px solid #f1f5f9;">{sev_badge}</td>
            <td style="padding: 8px 10px; border-bottom: 1px solid #f1f5f9;">
                <div style="font-family: monospace; font-weight: 700; color: #4f46e5; font-size: 11px;">{f.get('rule_id')}</div>
                <div style="font-weight: 600; color: #1e293b; font-size: 11px; margin-top: 2px;">{f.get('title')}</div>
                <div style="color: #64748b; font-size: 10px;">Family: {f.get('control_family')}</div>
            </td>
            <td style="padding: 8px 10px; border-bottom: 1px solid #f1f5f9;">
                <div style="font-weight: 600; color: #1e293b; font-size: 11px;">{f.get('resource_name')}</div>
                <div style="font-family: monospace; color: #64748b; font-size: 10px;">{f.get('resource_type')}</div>
            </td>
            <td style="padding: 8px 10px; text-align: center; border-bottom: 1px solid #f1f5f9;">{stat_badge}</td>
            <td style="padding: 8px 10px; font-family: monospace; font-size: 10px; color: #334155; max-width: 320px; word-break: break-word; border-bottom: 1px solid #f1f5f9;">
                {f.get('reason') or 'Evaluated against baseline.'}
            </td>
        </tr>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Compliance Audit Report - {target_scan.display_name}</title>
<style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        background-color: #f8fafc;
        color: #0f172a;
        padding: 32px 20px;
        line-height: 1.5;
    }}
    .container {{
        max-width: 1080px;
        margin: 0 auto;
        background: #ffffff;
        border-radius: 16px;
        box-shadow: 0 4px 20px rgba(0,0,0,0.06);
        border: 1px solid #e2e8f0;
        overflow: hidden;
    }}
    .no-print {{
        position: sticky;
        top: 0;
        z-index: 50;
        background: #0f172a;
        color: #ffffff;
        padding: 12px 24px;
        display: flex;
        align-items: center;
        justify-content: space-between;
    }}
    .btn {{
        background: #4f46e5;
        color: white;
        padding: 8px 18px;
        border-radius: 8px;
        font-weight: 600;
        font-size: 13px;
        border: none;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }}
    .btn:hover {{ background: #4338ca; }}
    .header {{
        padding: 36px 40px;
        background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%);
        color: #ffffff;
    }}
    .badge-report {{
        background: rgba(255,255,255,0.15);
        color: #e0e7ff;
        font-size: 11px;
        font-weight: 700;
        padding: 4px 10px;
        border-radius: 6px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        display: inline-block;
        margin-bottom: 12px;
    }}
    .kpi-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 16px;
        padding: 30px 40px;
        background: #f8fafc;
        border-bottom: 1px solid #e2e8f0;
    }}
    .kpi-card {{
        background: #ffffff;
        padding: 18px;
        border-radius: 12px;
        border: 1px solid #e2e8f0;
    }}
    .kpi-title {{ font-size: 11px; font-weight: 700; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 26px; font-weight: 800; color: #0f172a; margin-top: 4px; }}
    .section {{ padding: 32px 40px; border-bottom: 1px solid #e2e8f0; }}
    .section-title {{ font-size: 16px; font-weight: 700; color: #0f172a; margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between; }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 12px; }}
    th {{ background: #f8fafc; color: #475569; font-weight: 700; font-size: 11px; text-transform: uppercase; padding: 10px 14px; border-bottom: 2px solid #e2e8f0; }}
    @media print {{
        .no-print {{ display: none !important; }}
        body {{ padding: 0; background: white; }}
        .container {{ border: none; box-shadow: none; border-radius: 0; max-width: 100%; }}
        .header {{ padding: 24px 30px; }}
        .kpi-grid {{ padding: 20px 30px; }}
        .section {{ padding: 20px 30px; page-break-inside: auto; }}
        tr {{ page-break-inside: avoid; }}
    }}
</style>
</head>
<body>

<div class="no-print">
    <div style="font-size: 13px; font-weight: 600;">
        🛡️ Cloud Compliance Audit Report — {target_scan.display_name}
    </div>
    <div style="display: flex; gap: 10px;">
        <button class="btn" onclick="window.print()">
            🖨️ Print / Save as PDF
        </button>
    </div>
</div>

<div class="container">
    <div class="header">
        <span class="badge-report">Official Security Compliance Report</span>
        <h1 style="font-size: 28px; font-weight: 800; letter-spacing: -0.02em;">{iname}</h1>
        <p style="color: #c7d2fe; font-size: 13px; margin-top: 6px;">
            Cloud Provider: <strong>{pname}</strong> • {target_scan.display_name} • Completed on {date_str}
        </p>
    </div>

    <div class="kpi-grid">
        <div class="kpi-card" style="border-left: 4px solid {score_color};">
            <div class="kpi-title">Overall Score</div>
            <div class="kpi-value" style="color: {score_color};">{score}%</div>
            <div style="font-size: 11px; color: #64748b; margin-top: 2px;">{pass_rate}% Pass Rate</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-title">Total Evaluated</div>
            <div class="kpi-value">{total_checks}</div>
            <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Checks Executed</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-title" style="color: #10b981;">Passed Baseline</div>
            <div class="kpi-value" style="color: #10b981;">{passed_checks}</div>
            <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Compliant controls</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-title" style="color: #ef4444;">Failed Baseline</div>
            <div class="kpi-value" style="color: #ef4444;">{failed_checks}</div>
            <div style="font-size: 11px; color: #64748b; margin-top: 2px;">Action required</div>
        </div>
    </div>

    {drift_section_html}

    <div class="section">
        <div class="section-title">
            <span>Partition Security Health Breakdown</span>
            <span style="font-size: 12px; font-weight: normal; color: #64748b;">Infrastructure Segregation</span>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Component Partition</th>
                    <th style="text-align: center;">Total Controls</th>
                    <th style="text-align: center;">Passed</th>
                    <th style="text-align: center;">Failed</th>
                    <th style="text-align: right;">Compliance Health</th>
                </tr>
            </thead>
            <tbody>
                {cat_rows}
            </tbody>
        </table>
    </div>

    <div class="section">
        <div class="section-title">
            <span>Detailed Audit Findings Inventory</span>
            <span style="font-size: 12px; font-weight: normal; color: #64748b;">Showing {len(findings)} Evaluated Checks</span>
        </div>
        <table>
            <thead>
                <tr>
                    <th style="width: 40px; text-align: center;">#</th>
                    <th style="width: 80px; text-align: center;">Severity</th>
                    <th>Security Control / Rule</th>
                    <th>Target Resource</th>
                    <th style="width: 70px; text-align: center;">Status</th>
                    <th>Observed Finding / Evidence</th>
                </tr>
            </thead>
            <tbody>
                {findings_rows}
            </tbody>
        </table>
    </div>

    <div style="padding: 24px 40px; background: #f8fafc; text-align: center; color: #94a3b8; font-size: 11px;">
        Generated by Compliance Engine • Scan UUID: {target_scan.scan_uuid} • Authenticated Audit Report
    </div>
</div>

</body>
</html>"""


@api_router.get("/findings", response_model=Dict[str, Any])
def get_compliance_findings_v1(
    integration_id: Optional[int] = Query(None),
    scan_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Retrieve detailed compliance findings with filtering, search, and pagination."""
    uid = current_user.user_id if current_user.role != "superadmin" else None

    # 1. Resolve scan list
    scan_query = db.query(ComplianceScan).filter(ComplianceScan.status == "COMPLETED")
    if uid:
        scan_query = scan_query.filter(ComplianceScan.user_id == uid)
    if integration_id:
        scan_query = scan_query.filter(ComplianceScan.integration_id == integration_id)
    if provider_name:
        scan_query = scan_query.filter(ComplianceScan.provider_name == provider_name.lower())

    available_scans_raw = scan_query.order_by(ComplianceScan.created_at.desc()).limit(25).all()
    available_scans = [
        {
            "id": s.id,
            "scan_uuid": s.scan_uuid,
            "scan_name": s.display_name,
            "integration_id": s.integration_id,
            "integration_name": s.integration_name,
            "provider_name": s.provider_name,
            "score": s.overall_compliance_score,
            "created_at": s.created_at,
            "completed_at": s.completed_at,
            "total_checks": s.total_checks,
            "passed_checks": s.passed_checks,
            "failed_checks": s.failed_checks,
        }
        for s in available_scans_raw
    ]

    target_scan = None
    if scan_id:
        target_scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
    elif available_scans_raw:
        target_scan = available_scans_raw[0]

    empty_summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "muted": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    if not target_scan:
        return {
            "items": [],
            "total": 0,
            "total_unfiltered": 0,
            "summary": empty_summary,
            "scan": None,
            "available_scans": available_scans,
            "available_resource_types": [],
        }

    # 2. Resolve findings and metadata
    all_findings, cat_map, active_categories, summary, res_types = _resolve_all_findings_for_scan(db, target_scan)

    if not all_findings:
        return {
            "items": [],
            "total": 0,
            "total_unfiltered": 0,
            "summary": empty_summary,
            "scan": {
                "id": target_scan.id,
                "scan_uuid": target_scan.scan_uuid,
                "scan_name": target_scan.display_name,
                "integration_id": target_scan.integration_id,
                "integration_name": target_scan.integration_name,
                "provider_name": target_scan.provider_name,
                "score": target_scan.overall_compliance_score,
                "created_at": target_scan.created_at,
                "completed_at": target_scan.completed_at,
                "total_checks": target_scan.total_checks,
                "passed_checks": target_scan.passed_checks,
                "failed_checks": target_scan.failed_checks,
            },
            "available_scans": available_scans,
            "available_resource_types": [],
        }

    filtered = _filter_findings_list(
        all_findings=all_findings,
        category=category,
        severity=severity,
        status=status,
        resource_type=resource_type,
        search=search,
    )

    # Groupings for Rule-Centric and Resource-Centric UI tabs
    is_os_scan = (target_scan.provider_name or "").lower() == "openstack"
    by_rules_dict = {}
    seen_rule_res = set()
    for f in filtered:
        rid = (f.get("check_id") or f["rule_id"]) if is_os_scan else f["rule_id"]
        res_dedup_key = (rid, f["resource_id"])
        if is_os_scan and res_dedup_key in seen_rule_res:
            continue
        seen_rule_res.add(res_dedup_key)

        if rid not in by_rules_dict:
            rule_title = (
                f"{rid.replace('_', ' ').title()} ({f['rule_id']})"
                if is_os_scan and f.get("check_id")
                else f["title"]
            )
            by_rules_dict[rid] = {
                "rule_id": rid,
                "check_id": f.get("check_id") or rid,
                "title": rule_title,
                "description": f["description"],
                "severity": f["severity"],
                "control_family": f["control_family"],
                "remediation": f["remediation"],
                "powercli_assessment": f["powercli_assessment"],
                "total_checks": 0,
                "passed_checks": 0,
                "failed_checks": 0,
                "muted_checks": 0,
                "status": "PASS",
                "checks": [],
            }
        rentry = by_rules_dict[rid]
        rentry["total_checks"] += 1
        if f["status"] == "PASS":
            rentry["passed_checks"] += 1
        elif f["status"] == "FAIL":
            rentry["failed_checks"] += 1
            rentry["status"] = "FAIL"
        elif f["status"] == "MUTED":
            rentry["muted_checks"] += 1
        rentry["checks"].append({
            "finding_id": f["finding_id"],
            "rule_id": f["rule_id"],
            "check_id": f.get("check_id") or f["rule_id"],
            "provider_name": f.get("provider_name"),
            "integration_id": f.get("integration_id"),
            "scan_id": f.get("scan_id"),
            "framework_id": f.get("framework_id"),
            "resource_name": f["resource_name"],
            "resource_id": f["resource_id"],
            "resource_type": f["resource_type"],
            "status": f["status"],
            "reason": f["reason"],
            "remediation": f["remediation"],
            "powercli_assessment": f["powercli_assessment"],
            "powercli_remediation": f.get("powercli_remediation"),
            "baseline_value": f.get("baseline_value"),
            "default_value": f.get("default_value"),
            "setting_location": f.get("setting_location"),
            "action_needed": f.get("action_needed"),
            "is_default": f.get("is_default"),
            "is_default_label": f.get("is_default_label"),
            "potential_impact": f.get("potential_impact"),
            "disa_stig_id": f.get("disa_stig_id"),
            "pci_dss_id": f.get("pci_dss_id"),
            "vcf_compatible": f.get("vcf_compatible", True),
            "is_remediated": f.get("is_remediated", False),
            "remediation_id": f.get("remediation_id"),
            "remediation_mode": f.get("remediation_mode", "automated"),
            "is_automated": f.get("is_automated", True),
        })

    by_resources_dict = {}
    seen_res_check = set()
    for f in filtered:
        rname = f["resource_name"]
        cid_key = f.get("check_id") or f["rule_id"]
        if is_os_scan and (rname, cid_key) in seen_res_check:
            continue
        seen_res_check.add((rname, cid_key))

        if rname not in by_resources_dict:
            by_resources_dict[rname] = {
                "resource_name": rname,
                "resource_id": f["resource_id"],
                "resource_type": f["resource_type"],
                "total_checks": 0,
                "passed_checks": 0,
                "failed_checks": 0,
                "muted_checks": 0,
                "status": "PASS",
                "checks": [],
            }
        res_entry = by_resources_dict[rname]
        res_entry["total_checks"] += 1
        if f["status"] == "PASS":
            res_entry["passed_checks"] += 1
        elif f["status"] == "FAIL":
            res_entry["failed_checks"] += 1
            res_entry["status"] = "FAIL"
        elif f["status"] == "MUTED":
            res_entry["muted_checks"] += 1
        res_entry["checks"].append({
            "finding_id": f["finding_id"],
            "rule_id": f["rule_id"],
            "check_id": cid_key,
            "provider_name": f.get("provider_name"),
            "integration_id": f.get("integration_id"),
            "scan_id": f.get("scan_id"),
            "framework_id": f.get("framework_id"),
            "title": f["title"],
            "severity": f["severity"],
            "status": f["status"],
            "reason": f["reason"],
            "remediation": f["remediation"],
            "powercli_assessment": f["powercli_assessment"],
            "powercli_remediation": f.get("powercli_remediation"),
            "baseline_value": f.get("baseline_value"),
            "default_value": f.get("default_value"),
            "setting_location": f.get("setting_location"),
            "action_needed": f.get("action_needed"),
            "is_default": f.get("is_default"),
            "is_default_label": f.get("is_default_label"),
            "potential_impact": f.get("potential_impact"),
            "disa_stig_id": f.get("disa_stig_id"),
            "pci_dss_id": f.get("pci_dss_id"),
            "vcf_compatible": f.get("vcf_compatible", True),
            "is_remediated": f.get("is_remediated", False),
            "remediation_id": f.get("remediation_id"),
            "remediation_mode": f.get("remediation_mode", "automated"),
            "is_automated": f.get("is_automated", True),
        })

    paginated_items = filtered[offset : offset + limit]

    return {
        "items": paginated_items,
        "total": len(filtered),
        "total_unfiltered": len(all_findings),
        "summary": summary,
        "categories": active_categories,
        "by_rules": list(by_rules_dict.values()),
        "by_resources": list(by_resources_dict.values()),
        "scan": {
            "id": target_scan.id,
            "scan_uuid": target_scan.scan_uuid,
            "scan_name": target_scan.display_name,
            "integration_id": target_scan.integration_id,
            "integration_name": target_scan.integration_name,
            "provider_name": target_scan.provider_name,
            "score": target_scan.overall_compliance_score,
            "created_at": target_scan.created_at,
            "completed_at": target_scan.completed_at,
            "total_checks": target_scan.total_checks,
            "passed_checks": target_scan.passed_checks,
            "failed_checks": target_scan.failed_checks,
        },
        "available_scans": available_scans,
        "available_resource_types": res_types,
    }


@api_router.get("/scans/{scan_id}/export/csv")
def export_scan_findings_csv(
    scan_id: int,
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Export compliance scan findings as a CSV file matching current active filters."""
    target_scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
    if not target_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if current_user.role != "superadmin" and target_scan.user_id != current_user.user_id:
        raise HTTPException(status_code=403, detail="Not authorized to access this scan")

    all_findings, _, _, _, _ = _resolve_all_findings_for_scan(db, target_scan)
    filtered = _filter_findings_list(
        all_findings=all_findings,
        category=category,
        severity=severity,
        status=status,
        resource_type=resource_type,
        search=search,
    )

    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([
        "Scan ID",
        "Provider",
        "Integration Name",
        "Scan Timestamp",
        "Rule ID",
        "Rule Title",
        "Control Family",
        "Partition / Category",
        "Severity",
        "Target Resource Name",
        "Resource Type",
        "Status",
        "Reason / Evidence",
        "Remediation Guidance"
    ])

    for f in filtered:
        writer.writerow([
            target_scan.id,
            target_scan.provider_name or "Cloud",
            target_scan.integration_name or "",
            f.get("scan_date") or target_scan.completed_at or target_scan.created_at or "",
            f.get("rule_id") or "",
            f.get("title") or "",
            f.get("control_family") or "",
            f.get("category_name") or f.get("category_id") or "",
            (f.get("severity") or "medium").upper(),
            f.get("resource_name") or "",
            f.get("resource_type") or "",
            f.get("status") or "FAIL",
            (f.get("reason") or "").replace("\n", " ").strip(),
            (f.get("remediation") or "").replace("\n", " ").strip(),
        ])

    csv_data = output.getvalue()
    safe_name = (target_scan.integration_name or "scan").replace(" ", "_").lower()
    filename = f"compliance_audit_scan_{target_scan.id}_{safe_name}.csv"

    return Response(
        content=csv_data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@api_router.get("/scans/{scan_id}/export/json")
def export_scan_findings_json(
    scan_id: int,
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Export compliance scan findings as structured JSON dump."""
    target_scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
    if not target_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if current_user.role != "superadmin" and target_scan.user_id != current_user.user_id:
        raise HTTPException(status_code=403, detail="Not authorized to access this scan")

    all_findings, cat_map, categories, summary, _ = _resolve_all_findings_for_scan(db, target_scan)
    filtered = _filter_findings_list(
        all_findings=all_findings,
        category=category,
        severity=severity,
        status=status,
        resource_type=resource_type,
        search=search,
    )

    export_payload = {
        "metadata": {
            "scan_id": target_scan.id,
            "scan_uuid": target_scan.scan_uuid,
            "integration_id": target_scan.integration_id,
            "integration_name": target_scan.integration_name,
            "provider_name": target_scan.provider_name,
            "score": target_scan.overall_compliance_score,
            "total_checks": target_scan.total_checks,
            "passed_checks": target_scan.passed_checks,
            "failed_checks": target_scan.failed_checks,
            "scan_date": str(target_scan.completed_at or target_scan.created_at),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
        "summary": summary,
        "categories": categories,
        "findings_count": len(filtered),
        "findings": filtered,
    }

    safe_name = (target_scan.integration_name or "scan").replace(" ", "_").lower()
    filename = f"compliance_audit_scan_{target_scan.id}_{safe_name}.json"

    return Response(
        content=json.dumps(export_payload, indent=2, default=str),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@api_router.get("/scans/{scan_id}/export/html")
def export_scan_executive_report_html(
    scan_id: int,
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    resource_type: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    baseline_scan_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Generates and returns an executive-grade printable HTML compliance audit report."""
    target_scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
    if not target_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if current_user.role != "superadmin" and target_scan.user_id != current_user.user_id:
        raise HTTPException(status_code=403, detail="Not authorized to access this scan")

    all_findings, cat_map, categories, summary, _ = _resolve_all_findings_for_scan(db, target_scan)
    filtered = _filter_findings_list(
        all_findings=all_findings,
        category=category,
        severity=severity,
        status=status,
        resource_type=resource_type,
        search=search,
    )

    drift_data = None
    try:
        drift_data = get_scan_drift_v1(
            scan_id=scan_id,
            baseline_scan_id=baseline_scan_id,
            db=db,
            current_user=current_user,
        )
    except Exception as e:
        logger.warning(f"Could not compute drift for HTML report: {e}")

    html_content = _generate_executive_audit_html(
        target_scan=target_scan,
        summary=summary,
        categories=categories,
        findings=filtered,
        drift_data=drift_data,
    )

    return HTMLResponse(content=html_content, status_code=200)


@api_router.get("/scans/{scan_id}/drift", response_model=Dict[str, Any])
def get_scan_drift_v1(
    scan_id: int,
    baseline_scan_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Compares the current scan against any previous baseline scan (or defaults to the immediate previous).
    Detects configuration drift (regressions: PASS -> FAIL) and remediations (FAIL -> PASS).
    """
    target_scan = db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
    if not target_scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if current_user.role != "superadmin" and target_scan.user_id != current_user.user_id:
        raise HTTPException(status_code=403, detail="Not authorized to access this scan")

    # 1. Find all candidate baseline scans for this integration prior to target_scan.id
    raw_candidates = db.query(ComplianceScan).filter(
        ComplianceScan.integration_id == target_scan.integration_id,
        ComplianceScan.status == "COMPLETED",
        ComplianceScan.id < target_scan.id
    ).order_by(ComplianceScan.id.desc()).limit(25).all()

    if not raw_candidates:
        # Check if there are any other completed scans for this integration at all
        raw_candidates = db.query(ComplianceScan).filter(
            ComplianceScan.integration_id == target_scan.integration_id,
            ComplianceScan.status == "COMPLETED",
            ComplianceScan.id != target_scan.id
        ).order_by(ComplianceScan.id.desc()).limit(25).all()

    immediate_prev_id = raw_candidates[0].id if raw_candidates else None
    initial_scan_id = raw_candidates[-1].id if raw_candidates else None

    # Resolve target baseline scan
    prev_scan = None
    if baseline_scan_id:
        prev_scan = db.query(ComplianceScan).filter(
            ComplianceScan.id == baseline_scan_id,
            ComplianceScan.integration_id == target_scan.integration_id,
            ComplianceScan.status == "COMPLETED"
        ).first()

    # If baseline_scan_id not specified or not found, default to immediate previous
    if not prev_scan and raw_candidates:
        prev_scan = raw_candidates[0]

    available_baselines = [
        {
            "id": s.id,
            "scan_name": s.display_name,
            "score": s.overall_compliance_score,
            "total_checks": s.total_checks,
            "passed_checks": s.passed_checks,
            "failed_checks": s.failed_checks,
            "created_at": str(s.created_at),
            "is_immediate_previous": (s.id == immediate_prev_id),
            "is_initial_benchmark": (s.id == initial_scan_id and len(raw_candidates) > 1),
        }
        for s in raw_candidates
    ]

    # If this is the first scan ever, there is no previous scan to compare with
    if not prev_scan:
        return {
            "has_previous_scan": False,
            "current_scan": {
                "id": target_scan.id,
                "scan_name": target_scan.display_name,
                "created_at": target_scan.created_at,
                "completed_at": target_scan.completed_at,
                "score": target_scan.overall_compliance_score,
                "integration_name": target_scan.integration_name,
                "provider_name": target_scan.provider_name,
                "total_checks": target_scan.total_checks,
                "passed_checks": target_scan.passed_checks,
                "failed_checks": target_scan.failed_checks,
            },
            "previous_scan": None,
            "available_baselines": available_baselines,
            "message": "This is the initial baseline scan. Future scans will be automatically compared against this baseline to track configuration drift and remediations.",
            "summary": {
                "regressions_count": 0,
                "remediated_count": 0,
                "persistent_fail_count": target_scan.failed_checks or 0,
                "persistent_pass_count": target_scan.passed_checks or 0,
                "net_velocity": 0,
                "score_delta": 0.0,
                "new_resources_count": 0,
                "new_resources": [],
                "new_checks_count": 0,
            },
            "regressions": [],
            "remediated": [],
            "all_changes": [],
        }

    # 2. Resolve all findings for both scans
    curr_findings, _, _, _, _ = _resolve_all_findings_for_scan(db, target_scan)
    prev_findings, _, _, _, _ = _resolve_all_findings_for_scan(db, prev_scan)

    # Build lookup map for previous findings by unique key: (check_id/rule_id, resource_id)
    def make_finding_key(f):
        return f"{f.get('check_id') or f.get('rule_id')}::{f.get('resource_id', 'global')}"

    prev_map = {make_finding_key(f): f for f in prev_findings}
    curr_map = {make_finding_key(f): f for f in curr_findings}

    regressions = []
    remediated = []
    all_changes = []
    persistent_fail_count = 0
    persistent_pass_count = 0
    new_resources_set = set()
    new_checks_count = 0

    for key, c_item in curr_map.items():
        p_item = prev_map.get(key)
        c_status = (c_item.get("status") or "FAIL").upper()

        if not p_item:
            # Newly discovered check / resource in current scan
            new_checks_count += 1
            if c_item.get("resource_name"):
                new_resources_set.add(c_item.get("resource_name"))
            continue

        p_status = (p_item.get("status") or "FAIL").upper()

        # Did it regress? (Was PASS/MUTED, now FAIL)
        if p_status in ["PASS", "MUTED"] and c_status == "FAIL":
            change_obj = {
                "change_type": "REGRESSION",
                "rule_id": c_item.get("rule_id"),
                "title": c_item.get("title"),
                "resource_name": c_item.get("resource_name"),
                "resource_id": c_item.get("resource_id"),
                "resource_type": c_item.get("resource_type"),
                "category_id": c_item.get("category_id"),
                "category_name": c_item.get("category_name"),
                "severity": c_item.get("severity"),
                "previous_status": p_status,
                "current_status": c_status,
                "reason": c_item.get("reason"),
                "remediation": c_item.get("remediation"),
            }
            regressions.append(change_obj)
            all_changes.append(change_obj)

        # Was it remediated? (Was FAIL, now PASS/MUTED)
        elif p_status == "FAIL" and c_status in ["PASS", "MUTED"]:
            change_obj = {
                "change_type": "REMEDIATED",
                "rule_id": c_item.get("rule_id"),
                "title": c_item.get("title"),
                "resource_name": c_item.get("resource_name"),
                "resource_id": c_item.get("resource_id"),
                "resource_type": c_item.get("resource_type"),
                "category_id": c_item.get("category_id"),
                "category_name": c_item.get("category_name"),
                "severity": c_item.get("severity"),
                "previous_status": p_status,
                "current_status": c_status,
                "reason": c_item.get("reason"),
                "remediation": c_item.get("remediation"),
            }
            remediated.append(change_obj)
            all_changes.append(change_obj)

        elif p_status == "FAIL" and c_status == "FAIL":
            persistent_fail_count += 1
        elif p_status == "PASS" and c_status == "PASS":
            persistent_pass_count += 1

    curr_score = target_scan.overall_compliance_score or 0.0
    prev_score = prev_scan.overall_compliance_score or 0.0
    score_delta = round(curr_score - prev_score, 1)
    net_velocity = len(remediated) - len(regressions)

    return {
        "has_previous_scan": True,
        "current_scan": {
            "id": target_scan.id,
            "scan_name": target_scan.display_name,
            "created_at": target_scan.created_at,
            "completed_at": target_scan.completed_at,
            "score": curr_score,
            "integration_name": target_scan.integration_name,
            "provider_name": target_scan.provider_name,
            "total_checks": target_scan.total_checks,
            "passed_checks": target_scan.passed_checks,
            "failed_checks": target_scan.failed_checks,
        },
        "previous_scan": {
            "id": prev_scan.id,
            "scan_name": prev_scan.display_name,
            "created_at": prev_scan.created_at,
            "completed_at": prev_scan.completed_at,
            "score": prev_score,
            "integration_name": prev_scan.integration_name,
            "provider_name": prev_scan.provider_name,
            "total_checks": prev_scan.total_checks,
            "passed_checks": prev_scan.passed_checks,
            "failed_checks": prev_scan.failed_checks,
            "is_immediate_previous": (prev_scan.id == immediate_prev_id),
            "is_initial_benchmark": (prev_scan.id == initial_scan_id and len(raw_candidates) > 1),
        },
        "summary": {
            "regressions_count": len(regressions),
            "remediated_count": len(remediated),
            "persistent_fail_count": persistent_fail_count,
            "persistent_pass_count": persistent_pass_count,
            "net_velocity": net_velocity,
            "score_delta": score_delta,
            "new_resources_count": len(new_resources_set),
            "new_resources": sorted(list(new_resources_set)),
            "new_checks_count": new_checks_count,
        },
        "regressions": regressions,
        "remediated": remediated,
        "all_changes": all_changes,
        "available_baselines": available_baselines,
    }


@api_router.get("/scans/{scan_id}/drift/export/csv")
def export_scan_drift_csv(
    scan_id: int,
    baseline_scan_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Export configuration drift comparison (regressions and remediations) against baseline as a CSV."""
    drift_data = get_scan_drift_v1(
        scan_id=scan_id,
        baseline_scan_id=baseline_scan_id,
        db=db,
        current_user=current_user,
    )

    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([
        "Change Type",
        "Target Scan ID",
        "Target Score (%)",
        "Baseline Scan ID",
        "Baseline Score (%)",
        "Rule ID",
        "Rule Title",
        "Target Resource",
        "Resource Type",
        "Category",
        "Severity",
        "Baseline Status",
        "Current Status",
        "Drift Details",
        "Remediation Guidance"
    ])

    curr_id = drift_data.get("current_scan", {}).get("id")
    curr_score = drift_data.get("current_scan", {}).get("score")
    prev_id = drift_data.get("previous_scan", {}).get("id", "N/A") if drift_data.get("previous_scan") else "None"
    prev_score = drift_data.get("previous_scan", {}).get("score", "N/A") if drift_data.get("previous_scan") else "None"

    for c in drift_data.get("all_changes", []):
        writer.writerow([
            c.get("change_type"),
            curr_id,
            curr_score,
            prev_id,
            prev_score,
            c.get("rule_id"),
            c.get("title"),
            c.get("resource_name"),
            c.get("resource_type"),
            c.get("category_name"),
            c.get("severity"),
            c.get("previous_status"),
            c.get("current_status"),
            c.get("reason"),
            c.get("remediation"),
        ])

    output.seek(0)
    filename = f"drift_delta_scan{curr_id}_vs_baseline{prev_id}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@api_router.post("/mute", response_model=Dict[str, Any])
def mute_checks_v1(
    payload: MuteRequestPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Mute specific finding or control for an integration belonging to the current user."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == payload.integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    muted_count = 0
    items_to_mute = payload.items or []
    if not items_to_mute and payload.check_id and payload.resource_id:
        items_to_mute.append(payload)

    for item in items_to_mute:
        existing = db.query(ComplianceMuteRule).filter(
            ComplianceMuteRule.integration_id == payload.integration_id,
            ComplianceMuteRule.check_id == item.check_id,
            ComplianceMuteRule.resource_id == item.resource_id,
        ).first()

        if existing:
            existing.reason = item.reason or "Risk Accepted"
            existing.description = item.description
            existing.is_active = True
            existing.muted_by = current_user.user_email
            existing.updated_at = datetime.now(timezone.utc)
        else:
            rule = ComplianceMuteRule(
                user_id=current_user.user_id,
                integration_id=payload.integration_id,
                check_id=item.check_id,
                resource_id=item.resource_id,
                resource_name=item.resource_name or item.resource_id,
                resource_type=item.resource_type or "CloudResource",
                framework_id=item.framework_id,
                reason=item.reason or "Risk Accepted",
                description=item.description,
                muted_by=current_user.user_email,
                is_active=True,
            )
            db.add(rule)
        muted_count += 1

    db.commit()
    _reevaluate_latest_scan_report(db, payload.integration_id)
    return {"status": "success", "muted_count": muted_count, "message": f"Successfully muted {muted_count} check(s)."}


@api_router.post("/unmute", response_model=Dict[str, Any])
def unmute_checks_v1(
    payload: UnmuteRequestPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Unmute previously muted findings or controls."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == payload.integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    unmuted_count = 0
    items_to_unmute = payload.items or []
    if not items_to_unmute and payload.check_id and payload.resource_id:
        items_to_unmute.append(payload)

    for item in items_to_unmute:
        rules = db.query(ComplianceMuteRule).filter(
            ComplianceMuteRule.integration_id == payload.integration_id,
            ComplianceMuteRule.check_id == item.check_id,
            ComplianceMuteRule.resource_id == item.resource_id,
        ).all()
        for r in rules:
            r.is_active = False
            r.updated_at = datetime.now(timezone.utc)
            unmuted_count += 1

    db.commit()
    _reevaluate_latest_scan_report(db, payload.integration_id)
    return {"status": "success", "unmuted_count": unmuted_count, "message": f"Successfully unmuted {unmuted_count} check(s)."}


@api_router.get("/muted", response_model=List[Dict[str, Any]])
def get_muted_rules_v1(
    integration_id: int = Query(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List active mute rules for an integration."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    rules = db.query(ComplianceMuteRule).filter(
        ComplianceMuteRule.integration_id == integration_id,
        ComplianceMuteRule.is_active == True,
    ).all()

    return [
        {
            "id": r.id,
            "integration_id": r.integration_id,
            "user_id": r.user_id,
            "check_id": r.check_id,
            "resource_id": r.resource_id,
            "resource_name": r.resource_name,
            "resource_type": r.resource_type,
            "framework_id": r.framework_id,
            "reason": r.reason,
            "description": r.description,
            "created_at": r.created_at,
        }
        for r in rules
    ]


@api_router.get("/standards", response_model=List[Dict[str, Any]])
def get_standards_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List supported compliance standards and their requirements count."""
    p_name = (provider_name or "openstack").lower()
    if integration_id:
        integration = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id).first()
        if integration:
            p_name = integration.provider_name.lower()

    frameworks = get_standards_for_provider(db, p_name, active_only=True)
    return [
        {
            "id": fw.get("id"),
            "name": fw.get("name"),
            "version": fw.get("version"),
            "category": fw.get("category"),
            "description": fw.get("description"),
            "total_requirements": len(fw.get("requirements", [])),
        }
        for fw in frameworks
    ]


@api_router.get("/dashboard/overview", response_model=ComplianceDashboardOverviewResponse)
def get_dashboard_overview_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get high-level dashboard analytics (Threat Score, Severity breakdown, Resource Inventory)."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    return _compute_dashboard_metrics(db, user_id=uid, integration_id=integration_id, provider_name=provider_name)


@api_router.get("/dashboard/threat-score", response_model=ThreatScoreResponse)
def get_compliance_threat_score_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Dedicated endpoint for Prowler Threat Score card."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    metrics = _compute_dashboard_metrics(db, user_id=uid, integration_id=integration_id, provider_name=provider_name)
    return metrics["threat_score"]


@api_router.get("/dashboard/check-findings", response_model=CheckFindingsResponse)
def get_compliance_check_findings_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Dedicated endpoint for Check Findings donut chart card."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    metrics = _compute_dashboard_metrics(db, user_id=uid, integration_id=integration_id, provider_name=provider_name)
    return metrics["check_findings"]


@api_router.get("/dashboard/risk-severity", response_model=RiskSeverityResponse)
def get_compliance_risk_severity_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Dedicated endpoint for Risk Severity bar chart card."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    metrics = _compute_dashboard_metrics(db, user_id=uid, integration_id=integration_id, provider_name=provider_name)
    return metrics["risk_severity"]


@api_router.get("/dashboard/resource-inventory", response_model=ResourceInventoryResponse)
def get_compliance_resource_inventory_v1(
    integration_id: Optional[int] = Query(None),
    provider_name: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Dedicated endpoint for Resource Inventory cards."""
    uid = current_user.user_id if current_user.role != "superadmin" else None
    metrics = _compute_dashboard_metrics(db, user_id=uid, integration_id=integration_id, provider_name=provider_name)
    return {"categories": metrics["resource_inventory"], "inventory": metrics["resource_inventory"]}


@api_router.get("/catalog", response_model=Dict[str, Any])
def get_checks_catalog_v1(
    provider: Optional[str] = Query("all", description="Filter by provider: all, openstack, vmware"),
    mode: Optional[str] = Query("all", description="Filter by remediation mode: all, automated, guided"),
    severity: Optional[str] = Query("all", description="Filter by severity"),
    search: Optional[str] = Query(None, description="Search checks, titles, CLI commands, or frameworks"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Return full documented checks & remediation catalog for OpenStack and VMware."""
    from app.services.catalog_service import build_checks_catalog
    return build_checks_catalog(db, provider=provider, mode=mode, severity=severity, search=search)


@api_router.get("/catalog/export")
def export_checks_catalog_v1(
    provider: Optional[str] = Query("all", description="Filter by provider: all, openstack, vmware"),
    mode: Optional[str] = Query("all", description="Filter by remediation mode: all, automated, guided"),
    severity: Optional[str] = Query("all", description="Filter by severity"),
    search: Optional[str] = Query(None),
    format: str = Query("csv", description="Export format: csv, json, or md"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Download OpenStack and VMware checks & remediation documentation as CSV, JSON, or Markdown."""
    from fastapi.responses import Response
    from app.services.catalog_service import build_checks_catalog, export_catalog_bytes

    catalog = build_checks_catalog(db, provider=provider, mode=mode, severity=severity, search=search)
    payload, media_type, filename = export_catalog_bytes(catalog, fmt=format)
    return Response(
        content=payload,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
