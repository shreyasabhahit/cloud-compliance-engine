import re
from collections import Counter
from typing import Any, Dict, List, Literal, Optional, Tuple

from sqlalchemy.orm import Session

from app.db.models import ComplianceReport, ComplianceScan
from app.services.compliance_engine import ComplianceEngine

QueryRoute = Literal["sql", "rag", "both"]

_SQL_KEYWORDS = (
    "how many",
    "count",
    "total",
    "percentage",
    "score",
    "trend",
    "compare",
    "diff",
    "difference",
    "previous scan",
    "last scan",
    "history",
    "top failing",
    "most failed",
    "summary",
    "overview",
)
_RAG_KEYWORDS = (
    "how to",
    "how do i",
    "fix",
    "remediate",
    "remediation",
    "powercli",
    "why",
    "explain",
    "impact",
    "downtime",
    "reboot",
    "baseline",
    "rationale",
    "stig",
    "pci",
)


def classify_query_route(question: str) -> QueryRoute:
    """
    Lightweight rule-based Query Router choosing between:
      - 'sql': exact DB counts, scores, top failing rules, scan diffs
      - 'rag': semantic/keyword search across KB rules, standards, and specific host/VM findings
      - 'both': broad posture + remediation questions needing exact counts AND KB/finding details
    """
    q = (question or "").lower()
    wants_sql = any(kw in q for kw in _SQL_KEYWORDS) or bool(re.search(r"\bscan\s*#?\d+\b", q))
    wants_rag = any(kw in q for kw in _RAG_KEYWORDS)

    if wants_sql and wants_rag:
        return "both"
    if wants_sql:
        return "sql"
    return "rag"


_RULE_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "rule", "rules",
    "control", "controls", "check", "checks", "failed", "failing", "fail",
    "passed", "passing", "pass", "host", "hosts", "vm", "vms", "setting",
}


def _rule_query_tokens(rule_query: str) -> List[str]:
    tokens = [t for t in re.findall(r"[a-z0-9]+", (rule_query or "").lower()) if t not in _RULE_STOPWORDS]
    return tokens or re.findall(r"[a-z0-9]+", (rule_query or "").lower())


def _token_matches_text(tok: str, text: str) -> bool:
    if tok in text:
        return True
    # Handle word variants like "encryption" <-> "encrypted"
    return len(tok) >= 6 and tok[:6] in text


def _filter_findings_by_rule(
    findings: List[Dict[str, Any]],
    rule_query: str,
    status_filter: str = "FAIL",
    max_items: int = 60,
) -> Dict[str, Any]:
    raw_q = (rule_query or "").strip().lower()
    tokens = _rule_query_tokens(raw_q)
    norm_status = (status_filter or "FAIL").strip().upper()
    if norm_status not in ("FAIL", "PASS", "ALL"):
        norm_status = "FAIL"

    strict_matches: List[Dict[str, str]] = []
    partial_matches: List[Tuple[int, Dict[str, str]]] = []

    for f in findings:
        status = str(f.get("status_code") or f.get("status") or "UNKNOWN").upper()
        if norm_status != "ALL" and status != norm_status:
            continue
        rid = str(f.get("scg_id") or f.get("check_id") or "unknown")
        detail = str(f.get("status_detail") or "")
        hay = f"{rid} {detail}".lower()

        entry = {
            "resource_name": str(f.get("resource_name") or f.get("resource_id") or f.get("resource_uid") or "N/A"),
            "resource_type": str(f.get("resource_type") or "Unknown"),
            "rule_id": rid,
            "status": status,
        }
        if raw_q in rid.lower() or (tokens and all(_token_matches_text(t, hay) for t in tokens)):
            strict_matches.append(entry)
        elif len(tokens) > 1:
            rid_lower = rid.lower()
            overlap = sum(1 for t in tokens if _token_matches_text(t, rid_lower))
            if overlap > 0:
                partial_matches.append((overlap, entry))

    chosen = strict_matches
    if not chosen and partial_matches:
        best_overlap = max(score for score, _ in partial_matches)
        chosen = [entry for score, entry in partial_matches if score == best_overlap]

    by_rule: Counter = Counter(e["rule_id"] for e in chosen)
    by_type: Counter = Counter(e["resource_type"] for e in chosen)
    return {
        "query": rule_query,
        "status_filter": norm_status,
        "exact_total_matching": len(chosen),
        "by_rule_id": dict(by_rule),
        "by_resource_type": dict(by_type),
        "showing": min(len(chosen), max_items),
        "truncated": len(chosen) > max_items,
        "resources": chosen[:max_items],
    }


def get_scan_analytics(
    db: Session,
    user_id: Optional[int],
    scan_id: Optional[int] = None,
    scan_name: Optional[str] = None,
    provider: Optional[str] = None,
    compare_previous: bool = True,
    rule_query: Optional[str] = None,
    status_filter: str = "FAIL",
) -> Dict[str, Any]:
    """
    Tool 1 (PostgreSQL Analytics): compute exact compliance counts, top failing controls,
    resource-type breakdown, optional rule-level resource list, and drift diff against prior scan.
    """
    base_q = db.query(ComplianceScan).filter(ComplianceScan.status == "COMPLETED")
    if user_id is not None:
        base_q = base_q.filter(ComplianceScan.user_id == user_id)
    if provider and provider.strip().lower() not in ("all", ""):
        prov_low = provider.strip().lower()
        prov_list = ["vmware", "vsphere"] if prov_low in ("vmware", "vsphere") else [prov_low]
        base_q = base_q.filter(ComplianceScan.provider_name.in_(prov_list))

    if scan_id is not None:
        target = base_q.filter(ComplianceScan.id == scan_id).first()
    elif scan_name:
        target = (
            base_q.filter(ComplianceScan.scan_name.ilike(f"%{scan_name.strip()}%"))
            .order_by(ComplianceScan.id.desc())
            .first()
        )
    else:
        target = base_q.order_by(ComplianceScan.id.desc()).first()
    if not target:
        return {"error": "No completed compliance scans found."}

    report = db.query(ComplianceReport).filter(ComplianceReport.scan_id == target.id).first()
    findings = (
        ComplianceEngine.decompress_json(report.native_findings_data)
        if (report and report.native_findings_data)
        else []
    )

    by_resource_type: Dict[str, Dict[str, Any]] = {}
    all_res_by_type: Dict[str, Dict[str, None]] = {}
    fail_res_by_type: Dict[str, Dict[str, None]] = {}
    failing_rule_counts: Counter = Counter()
    current_status_map: Dict[str, str] = {}

    for f in findings:
        rid = f.get("scg_id") or f.get("check_id") or "unknown"
        res_uid = f.get("resource_uid") or f.get("resource_id") or "N/A"
        res_name = str(f.get("resource_name") or f.get("resource_id") or res_uid or "N/A")
        rtype = f.get("resource_type") or "Unknown"
        status = f.get("status_code") or f.get("status") or "UNKNOWN"

        bucket = by_resource_type.setdefault(
            rtype,
            {"total_checks": 0, "passed_checks": 0, "failed_checks": 0},
        )
        all_res_by_type.setdefault(rtype, {})[res_name] = None
        if status == "PASS":
            bucket["passed_checks"] += 1
            bucket["total_checks"] += 1
        elif status == "FAIL":
            bucket["failed_checks"] += 1
            bucket["total_checks"] += 1
            fail_res_by_type.setdefault(rtype, {})[res_name] = None
            failing_rule_counts[rid] += 1
        current_status_map[f"{rid}|{res_uid}"] = status

    for rtype, bucket in by_resource_type.items():
        all_names = list(all_res_by_type.get(rtype, {}).keys())
        fail_names = list(fail_res_by_type.get(rtype, {}).keys())
        bucket["distinct_total_resources"] = len(all_names)
        bucket["distinct_failing_resources"] = len(fail_names)
        bucket["failing_resource_names"] = fail_names[:30]
        if len(fail_names) > 30:
            bucket["failing_names_truncated"] = True

    result: Dict[str, Any] = {
        "scan_name": target.display_name,
        "integration_name": target.integration_name,
        "provider_name": target.provider_name,
        "completed_at": target.completed_at.isoformat() if target.completed_at else None,
        "overall_compliance_score": target.overall_compliance_score,
        "total_checks": target.total_checks,
        "passed_checks": target.passed_checks,
        "failed_checks": target.failed_checks,
        "muted_checks": target.muted_checks,
        "by_resource_type": by_resource_type,
        "top_failing_rules": [
            {"rule_id": rid, "failed_resources": cnt}
            for rid, cnt in failing_rule_counts.most_common(10)
        ],
    }

    if rule_query and rule_query.strip():
        result["rule_filter_results"] = _filter_findings_by_rule(
            findings=findings,
            rule_query=rule_query.strip(),
            status_filter=status_filter,
        )

    if compare_previous:
        prev_q = (
            db.query(ComplianceScan)
            .filter(
                ComplianceScan.status == "COMPLETED",
                ComplianceScan.integration_id == target.integration_id,
                ComplianceScan.id < target.id,
            )
        )
        if user_id is not None:
            prev_q = prev_q.filter(ComplianceScan.user_id == user_id)
        prev = prev_q.order_by(ComplianceScan.id.desc()).first()

        if prev:
            prev_report = db.query(ComplianceReport).filter(ComplianceReport.scan_id == prev.id).first()
            prev_findings = (
                ComplianceEngine.decompress_json(prev_report.native_findings_data)
                if (prev_report and prev_report.native_findings_data)
                else []
            )
            prev_status_map = {
                f"{f.get('scg_id') or f.get('check_id') or 'unknown'}|{f.get('resource_uid') or f.get('resource_id') or 'N/A'}": (
                    f.get("status_code") or f.get("status") or "UNKNOWN"
                )
                for f in prev_findings
            }
            newly_failed = [
                k for k, st in current_status_map.items()
                if st == "FAIL" and prev_status_map.get(k) == "PASS"
            ]
            resolved = [
                k for k, st in current_status_map.items()
                if st == "PASS" and prev_status_map.get(k) == "FAIL"
            ]
            result["previous_scan_diff"] = {
                "previous_scan_name": prev.display_name,
                "previous_completed_at": prev.completed_at.isoformat() if prev.completed_at else None,
                "previous_total_checks": prev.total_checks,
                "previous_failed_checks": prev.failed_checks,
                "newly_failed_count": len(newly_failed),
                "resolved_count": len(resolved),
                "sample_newly_failed": newly_failed[:5],
                "sample_resolved": resolved[:5],
            }

    return result
