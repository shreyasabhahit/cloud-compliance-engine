import hashlib
import math
import re
import time
import uuid
import zlib
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import httpx
from qdrant_client import models

from app.config import settings
from app.db.models import ComplianceReport, ComplianceScan, ComplianceStandard, KBEntry
from app.db.session import SessionLocal
from app.services.compliance_engine import ComplianceEngine
from app.services.rag_store import ensure_compliance_collection, get_qdrant_client

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into",
    "is", "it", "of", "on", "or", "that", "the", "this", "to", "use", "with",
}


def make_point_id(source_type: str, unique_key: str) -> str:
    """Create a deterministic UUID so re-ingesting the same rule updates in place."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{source_type}:{unique_key}"))


def tokenize_for_sparse(text: str) -> List[str]:
    """Extract normalized exact identifiers (e.g. ESXi-80-000227, Security.PasswordMaxDays) and word tokens."""
    raw_tokens = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", (text or "").lower())
    tokens: List[str] = []
    for tok in raw_tokens:
        clean = tok.strip("._-")
        if not clean or clean in STOPWORDS:
            continue
        tokens.append(clean)
        if any(sep in clean for sep in (".", "-", "_")):
            for part in re.split(r"[._-]+", clean):
                if part and part not in STOPWORDS and len(part) > 1:
                    tokens.append(part)
    return tokens


def text_to_sparse_vector(text: str) -> models.SparseVector:
    """Convert text into a sorted sparse TF vector (Qdrant applies server-side IDF)."""
    counts = Counter(tokenize_for_sparse(text))
    index_weights: Dict[int, float] = {}
    for token, tf in counts.items():
        idx = zlib.crc32(token.encode("utf-8")) & 0x7FFFFFFF
        weight = 1.0 + math.log(tf)
        index_weights[idx] = max(index_weights.get(idx, 0.0), weight)

    sorted_items = sorted(index_weights.items(), key=lambda x: x[0])
    return models.SparseVector(
        indices=[idx for idx, _ in sorted_items],
        values=[round(val, 4) for _, val in sorted_items],
    )


def embed_texts(texts: List[str]) -> List[List[float]]:
    """Call Ollama /api/embed to produce dense vectors matching EMBEDDING_DIM."""
    url = f"{settings.get_ollama_base_url()}/api/embed"
    payload = {
        "model": settings.EMBEDDING_MODEL_NAME,
        "input": texts,
    }
    with httpx.Client(timeout=120.0) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        embeddings = resp.json().get("embeddings", [])

    if len(embeddings) != len(texts):
        raise ValueError(f"Expected {len(texts)} embeddings, got {len(embeddings)}")
    for vec in embeddings:
        if len(vec) != settings.EMBEDDING_DIM:
            raise ValueError(f"Embedding dimension mismatch: expected {settings.EMBEDDING_DIM}, got {len(vec)}")
    return embeddings


def format_kb_entry_chunk(entry: KBEntry) -> Tuple[str, Dict[str, Any]]:
    """Convert one KBEntry row into searchable plain text and structured Qdrant payload."""
    execution = entry.execution or {}
    params = execution.get("params", {}) or {}
    guidance = entry.guidance or {}
    impact = guidance.get("impact", {}) or {}
    prereqs = guidance.get("prerequisites", []) or []
    failures = guidance.get("failure_modes", []) or []

    option = params.get("option") or params.get("setting_location") or ""
    baseline = params.get("value")
    pcli_rem = params.get("official_powercli_remediation") or ""
    pcli_ass = params.get("official_powercli_assessment") or ""
    os_cli = params.get("official_openstack_cli") or ""
    os_rb = params.get("rollback_openstack_cli") or ""
    os_steps = params.get("official_runbook_steps") or []

    lines = [
        f"Control ID: {entry.control_id}",
        f"Provider: {entry.provider} ({entry.platform} {entry.version}) | Resource Type: {entry.resource_type}",
        f"Objective: {entry.objective or 'N/A'} | Risk: {execution.get('min_risk', 'medium')} | Action: {execution.get('action_id', 'manual_guidance')}",
    ]
    if option:
        lines.append(f"Parameter / Location: {option} | Required Baseline: {baseline}")
    if params.get("disa_stig") or params.get("pci_dss"):
        lines.append(f"Cross-References: DISA STIG={params.get('disa_stig', 'N/A')}, PCI-DSS={params.get('pci_dss', 'N/A')}")
    if impact.get("notes"):
        lines.append(f"Guidance & Impact: {impact['notes']}")
    lines.append(f"Downtime: {bool(impact.get('downtime', False))} | Reboot Required: {bool(impact.get('reboot_required', False))}")
    if prereqs:
        lines.append("Prerequisites: " + "; ".join(str(p) for p in prereqs))
    if failures:
        lines.append("Failure Modes: " + "; ".join(str(f) for f in failures))
    if pcli_rem and pcli_rem != "N/A":
        lines.append(f"Official PowerCLI Remediation: {pcli_rem}")
    if pcli_ass and pcli_ass != "N/A":
        lines.append(f"Official PowerCLI Assessment: {pcli_ass}")
    if os_cli:
        lines.append(f"Official OpenStack CLI Remediation: {os_cli}")
    if os_rb:
        lines.append(f"OpenStack Rollback CLI: {os_rb}")
    if os_steps:
        lines.append("Runbook Steps: " + " | ".join(str(s) for s in os_steps))

    text = "\n".join(lines)
    payload: Dict[str, Any] = {
        "source_type": "kb_rule",
        "provider": entry.provider,
        "platform": entry.platform,
        "version": entry.version,
        "rule_id": entry.control_id,
        "resource_type": entry.resource_type,
        "severity": execution.get("min_risk", "medium"),
        "action_id": execution.get("action_id", "manual_guidance"),
        "option": str(option),
        "baseline_value": str(baseline) if baseline is not None else "",
        "disa_stig": str(params.get("disa_stig") or ""),
        "pci_dss": str(params.get("pci_dss") or ""),
        "downtime": bool(impact.get("downtime", False)),
        "reboot_required": bool(impact.get("reboot_required", False)),
        "powercli_remediation": pcli_rem,
        "powercli_assessment": pcli_ass,
        "cli_command": os_cli or pcli_rem or pcli_ass,
        "rollback_command": os_rb,
        "text": text,
    }
    return text, payload


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _upsert_chunks_batched(
    items: List[Tuple[str, str, Dict[str, Any]]],
    batch_size: int = 32,
    skip_unchanged: bool = True,
) -> Dict[str, int]:
    """
    Upsert (point_id, text, payload) tuples into Qdrant in batches.
    Skips re-embedding unchanged items by comparing payload content_hash.
    """
    ensure_compliance_collection()
    qdrant = get_qdrant_client()
    collection = settings.QDRANT_COLLECTION

    enriched: List[Tuple[str, str, Dict[str, Any]]] = []
    for point_id, text, payload in items:
        p = dict(payload)
        p["content_hash"] = _sha256_text(text)
        enriched.append((point_id, text, p))

    existing_map: Dict[str, Dict[str, Any]] = {}
    if skip_unchanged and enriched:
        for i in range(0, len(enriched), 256):
            batch_ids = [item[0] for item in enriched[i : i + 256]]
            records = qdrant.retrieve(
                collection_name=collection,
                ids=batch_ids,
                with_payload=["content_hash", "scan_id"],
                with_vectors=False,
            )
            for rec in records:
                existing_map[str(rec.id)] = rec.payload or {}

    to_embed: List[Tuple[str, str, Dict[str, Any]]] = []
    scan_id_refresh: Dict[int, List[str]] = {}
    skipped = 0

    for point_id, text, payload in enriched:
        prev = existing_map.get(point_id)
        if prev and prev.get("content_hash") == payload["content_hash"]:
            skipped += 1
            new_scan_id = payload.get("scan_id")
            if new_scan_id is not None and prev.get("scan_id") != new_scan_id:
                scan_id_refresh.setdefault(int(new_scan_id), []).append(point_id)
            continue
        to_embed.append((point_id, text, payload))

    for new_scan_id, pids in scan_id_refresh.items():
        qdrant.set_payload(
            collection_name=collection,
            payload={"scan_id": new_scan_id},
            points=pids,
            wait=True,
        )

    embedded = 0
    for i in range(0, len(to_embed), batch_size):
        batch = to_embed[i : i + batch_size]
        dense_vectors = embed_texts([b[1] for b in batch])
        points = [
            models.PointStruct(
                id=point_id,
                vector={
                    "dense": dense_vec,
                    "sparse": text_to_sparse_vector(text),
                },
                payload=payload,
            )
            for (point_id, text, payload), dense_vec in zip(batch, dense_vectors)
        ]
        qdrant.upsert(collection_name=collection, points=points, wait=True)
        embedded += len(batch)

    return {"total": len(enriched), "embedded": embedded, "skipped": skipped}


def ingest_single_kb_rule(control_id: str) -> Dict[str, Any]:
    """Ingest a single KBEntry by control_id into Qdrant (Step 2A visual inspection helper)."""
    t0 = time.perf_counter()
    db = SessionLocal()
    try:
        entry = db.query(KBEntry).filter(KBEntry.control_id == control_id).first()
        if not entry:
            raise ValueError(f"KBEntry '{control_id}' not found in PostgreSQL.")
        text, payload = format_kb_entry_chunk(entry)
    finally:
        db.close()

    point_id = make_point_id("kb_rule", control_id)
    stats = _upsert_chunks_batched([(point_id, text, payload)], batch_size=1, skip_unchanged=False)

    qdrant = get_qdrant_client()
    info = qdrant.get_collection(settings.QDRANT_COLLECTION)
    return {
        "point_id": point_id,
        "control_id": control_id,
        "points_count": info.points_count,
        "dense_dim": settings.EMBEDDING_DIM,
        "sparse_non_zero_terms": len(text_to_sparse_vector(text).indices),
        "sample_tokens": list(dict.fromkeys(tokenize_for_sparse(text)))[:15],
        "text_chars": len(text),
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        **stats,
    }


def ingest_kb_entries(provider: str = "vmware", batch_size: int = 32) -> Dict[str, Any]:
    """Ingest all KBEntry rows for a provider into Qdrant."""
    t0 = time.perf_counter()
    db = SessionLocal()
    try:
        entries = db.query(KBEntry).filter(KBEntry.provider == provider.lower()).all()
        items: List[Tuple[str, str, Dict[str, Any]]] = []
        for entry in entries:
            text, payload = format_kb_entry_chunk(entry)
            items.append((make_point_id("kb_rule", entry.control_id), text, payload))
    finally:
        db.close()

    stats = _upsert_chunks_batched(items, batch_size=batch_size, skip_unchanged=True)
    return {"source_type": "kb_rule", "provider": provider, "elapsed_ms": int((time.perf_counter() - t0) * 1000), **stats}


def format_standard_requirement_chunk(std: ComplianceStandard, req: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Format one ComplianceStandard requirement into searchable text and Qdrant payload."""
    req_id = req.get("id", "unknown")
    title = req.get("title", req_id)
    desc = req.get("description", "")
    severity = req.get("severity", "medium")
    family = req.get("control_family", "General")
    param = req.get("config_param", "")
    default_val = req.get("default_value", "")
    baseline_val = req.get("baseline_value", "")
    target_type = req.get("target_type", "")
    pcli_ass = req.get("powercli_assessment", "")
    remediation = req.get("remediation", "")
    check_ids = req.get("check_ids") or []

    lines = [
        f"Framework: {std.name} ({std.framework_id} v{std.version}) | Provider: {std.provider_name}",
        f"Requirement ID: {req_id} | Title: {title}",
        f"Severity: {severity} | Control Family: {family} | Target: {target_type or std.provider_name}",
    ]
    if check_ids:
        lines.append(f"Mapped Check IDs: {', '.join(str(c) for c in check_ids)}")
    if desc:
        lines.append(f"Rationale & Description: {desc}")
    if param:
        lines.append(f"Parameter: {param} | Default: {default_val} | Required Baseline: {baseline_val}")
    if pcli_ass and pcli_ass != "N/A":
        lines.append(f"PowerCLI Audit: {pcli_ass}")
    if remediation and remediation != "N/A":
        lines.append(f"Remediation Guidance: {remediation}")

    text = "\n".join(lines)
    payload: Dict[str, Any] = {
        "source_type": "standard_req",
        "provider": "vmware" if std.provider_name in ("vsphere", "vmware") else std.provider_name,
        "framework_id": std.framework_id,
        "rule_id": req_id,
        "check_ids": [str(c) for c in check_ids],
        "title": title,
        "severity": severity,
        "control_family": family,
        "resource_type": target_type,
        "text": text,
    }
    return text, payload


def ingest_standard_requirements(framework_id: str = "VMware-8.0", batch_size: int = 32) -> Dict[str, Any]:
    """Ingest all requirements for a ComplianceStandard framework (e.g. VMware-8.0) into Qdrant."""
    t0 = time.perf_counter()
    db = SessionLocal()
    try:
        std = db.query(ComplianceStandard).filter(ComplianceStandard.framework_id == framework_id).first()
        if not std:
            raise ValueError(f"ComplianceStandard '{framework_id}' not found.")
        items: List[Tuple[str, str, Dict[str, Any]]] = []
        for req in std.requirements or []:
            text, payload = format_standard_requirement_chunk(std, req)
            unique_key = f"{std.provider_name}:{std.framework_id}:{req.get('id')}"
            items.append((make_point_id("standard_req", unique_key), text, payload))
    finally:
        db.close()

    stats = _upsert_chunks_batched(items, batch_size=batch_size, skip_unchanged=True)
    return {"source_type": "standard_req", "framework_id": framework_id, "elapsed_ms": int((time.perf_counter() - t0) * 1000), **stats}


def ingest_provider_standards(provider: str = "openstack", batch_size: int = 32) -> Dict[str, Any]:
    """Ingest all active ComplianceStandard requirements for a provider (e.g. all 19 OpenStack frameworks)."""
    t0 = time.perf_counter()
    norm_prov = "vsphere" if provider.lower() in ("vmware", "vsphere") else provider.lower()
    db = SessionLocal()
    try:
        stds = db.query(ComplianceStandard).filter(
            ComplianceStandard.provider_name == norm_prov,
            ComplianceStandard.is_active == True,
        ).all()
        items: List[Tuple[str, str, Dict[str, Any]]] = []
        for std in stds:
            for req in std.requirements or []:
                text, payload = format_standard_requirement_chunk(std, req)
                unique_key = f"{std.provider_name}:{std.framework_id}:{req.get('id')}"
                items.append((make_point_id("standard_req", unique_key), text, payload))
    finally:
        db.close()

    stats = _upsert_chunks_batched(items, batch_size=batch_size, skip_unchanged=True)
    return {"source_type": "standard_req", "provider": provider, "frameworks": len(stds), "elapsed_ms": int((time.perf_counter() - t0) * 1000), **stats}


def ingest_scan_findings(scan_id: Optional[int] = None, batch_size: int = 32) -> Dict[str, Any]:
    """
    Ingest the latest COMPLETED scan findings (or a specific scan_id) per integration.
    Overwrites previous scan vectors for the same integration_id and removes deleted resources,
    skipping re-embedding unchanged findings via content_hash.
    """
    t0 = time.perf_counter()
    db = SessionLocal()
    try:
        query = db.query(ComplianceScan).filter(ComplianceScan.status == "COMPLETED")
        scan = query.filter(ComplianceScan.id == scan_id).first() if scan_id else query.order_by(ComplianceScan.id.desc()).first()
        if not scan:
            raise ValueError("No COMPLETED ComplianceScan found to ingest.")

        report = db.query(ComplianceReport).filter(ComplianceReport.scan_id == scan.id).first()
        if not report or not report.native_findings_data:
            raise ValueError(f"Scan #{scan.id} has no native_findings_data.")

        findings = ComplianceEngine.decompress_json(report.native_findings_data)

        severity_map: Dict[str, str] = {}
        prov_norm = "vsphere" if (scan.provider_name or "").lower() in ("vsphere", "vmware") else (scan.provider_name or "").lower()
        stds = db.query(ComplianceStandard).filter(ComplianceStandard.provider_name == prov_norm).all()
        for std in stds:
            for req in std.requirements or []:
                for cid in req.get("check_ids", [req.get("id")]):
                    severity_map[str(cid).lower()] = req.get("severity", "medium")

        items: List[Tuple[str, str, Dict[str, Any]]] = []
        for f in findings:
            rule_id = f.get("scg_id") or f.get("check_id") or ""
            if not rule_id:
                continue
            status = f.get("status_code") or f.get("status") or "UNKNOWN"
            res_uid = f.get("resource_uid") or f.get("resource_id") or "N/A"
            res_name = f.get("resource_name") or res_uid
            res_type = f.get("resource_type") or "vSphereResource"
            detail = f.get("status_detail") or f.get("reason") or ""
            severity = f.get("severity") or severity_map.get(rule_id.lower(), "medium")

            text = "\n".join([
                f"Live Scan Finding | Integration: {scan.integration_name}",
                f"Control ID: {rule_id} | Status: {status} | Severity: {severity}",
                f"Resource: {res_name} ({res_type}, uid={res_uid})",
                f"Observed State: {detail}",
            ])
            payload: Dict[str, Any] = {
                "source_type": "scan_finding",
                "provider": "vmware" if scan.provider_name in ("vsphere", "vmware") else scan.provider_name,
                "scan_id": scan.id,
                "integration_id": scan.integration_id,
                "integration_name": scan.integration_name,
                "user_id": scan.user_id,
                "rule_id": rule_id,
                "status": status,
                "severity": severity,
                "resource_uid": res_uid,
                "resource_name": res_name,
                "resource_type": res_type,
                "text": text,
            }
            point_id = make_point_id("scan_finding", f"{scan.integration_id}:{rule_id}:{res_uid}")
            items.append((point_id, text, payload))

        integration_id = scan.integration_id
        resolved_scan_id = scan.id
    finally:
        db.close()

    stats = _upsert_chunks_batched(items, batch_size=batch_size, skip_unchanged=True)

    # Remove stale findings belonging to resources no longer present in this integration's latest scan
    qdrant = get_qdrant_client()
    qdrant.delete(
        collection_name=settings.QDRANT_COLLECTION,
        points_selector=models.FilterSelector(
            filter=models.Filter(
                must=[
                    models.FieldCondition(key="source_type", match=models.MatchValue(value="scan_finding")),
                    models.FieldCondition(key="integration_id", match=models.MatchValue(value=integration_id)),
                ],
                must_not=[
                    models.FieldCondition(key="scan_id", match=models.MatchValue(value=resolved_scan_id)),
                ],
            )
        ),
        wait=True,
    )

    return {
        "source_type": "scan_finding",
        "scan_id": resolved_scan_id,
        "integration_id": integration_id,
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        **stats,
    }
