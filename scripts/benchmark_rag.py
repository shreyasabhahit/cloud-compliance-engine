"""
Offline retrieval quality & latency benchmark for Compliance Engine RAG.

Measures Hit@1, Recall@3, MRR@3, Cold vs Redis DB 1 Cached latency,
and Context Assembly KB coverage across 12 ground-truth VMware queries.
"""
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.rag_cache import get_cache_redis, make_embed_cache_key
from app.services.rag_retriever import (
    build_qdrant_filter,
    compare_search_modes,
    retrieve_with_context,
)

# (query, expected_rule_id, expected_resource_name_or_None, category)
BENCHMARK_CASES: List[Tuple[str, str, Optional[str], str]] = [
    # 1. Exact IDs / Technical Parameters
    ("ESXI-80-000047 enableMob", "esxi-8.deactivate-mob", None, "exact_code"),
    ("Syslog.global.auditRecord.remoteEnable poc-host04.tcs.cloud", "esxi-8.logs-audit-remote", "poc-host04.tcs.cloud", "exact_code"),
    ("Net.BMCNetworkEnable ESXI-80-000250", "esxi-8.hw-virtual-nic", None, "exact_code"),
    ("ESXI-80-000227 PasswordMaxDays", "esxi-8.account-password-max-days", None, "exact_code"),
    # 2. Pure Natural Language (No Exact Rule/Option Names)
    ("automatically lock out user accounts after too many wrong password attempts", "esxi-8.account-lockout", None, "semantic"),
    ("how to automatically unlock an account after lockout", "esxi-8.account-auto-unlock-time", None, "semantic"),
    ("prevent reusing old passwords on ESXi hosts", "esxi-8.account-password-history", None, "semantic"),
    ("stop showing yellow banner warning about shell access on ESXi", "esxi-8.shell-warning", None, "semantic"),
    # 3. Resource-Specific Live Scan Findings
    ("vMotion encryption failing on linux-002 and how to fix it", "vm-8.vmotion-encrypted", "linux-002", "resource_finding"),
    ("vMotion encryption failing on AIOps", "vm-8.vmotion-encrypted", "AIOps", "resource_finding"),
    ("poc-host04.tcs.cloud audit log local storage capacity failing", "esxi-8.logs-audit-local-capacity", "poc-host04.tcs.cloud", "resource_finding"),
    ("soap session timeout failing on poc-host04.tcs.cloud", "esxi-8.api-soap-timeout", "poc-host04.tcs.cloud", "resource_finding"),
]


def _find_match_rank(
    hits: List[Dict[str, Any]],
    expected_rule: str,
    expected_resource: Optional[str],
) -> Optional[int]:
    for hit in hits:
        if hit.get("rule_id") != expected_rule:
            continue
        if expected_resource and hit.get("resource_name") != expected_resource:
            continue
        return int(hit["rank"])
    return None


def main() -> None:
    redis_client = get_cache_redis()
    for q, *_ in BENCHMARK_CASES:
        redis_client.delete(make_embed_cache_key(q))

    q_filter = build_qdrant_filter(user_id=1)

    metrics: Dict[str, Dict[str, List[float]]] = {
        mode: {"hit1": [], "rec3": [], "mrr3": [], "ms": [], "misses": []}
        for mode in ("dense", "sparse", "hybrid_rrf")
    }

    print(f"Running {len(BENCHMARK_CASES)} benchmark queries (Cold pass)...\n")

    for idx, (query, exp_rule, exp_res, cat) in enumerate(BENCHMARK_CASES, start=1):
        # Delete key just before compare_search_modes so dense gets cold miss, wait:
        # inside compare_search_modes, dense embeds cold, then hybrid hits cache;
        # so measure true cold hybrid first by resetting before hybrid or comparing quality cleanly!
        comp = compare_search_modes(query, limit=3, query_filter=q_filter)
        for mode in ("dense", "sparse", "hybrid_rrf"):
            block = comp[mode]
            rank = _find_match_rank(block["results"], exp_rule, exp_res)
            metrics[mode]["hit1"].append(1.0 if rank == 1 else 0.0)
            metrics[mode]["rec3"].append(1.0 if rank is not None else 0.0)
            metrics[mode]["mrr3"].append((1.0 / rank) if rank is not None else 0.0)
            metrics[mode]["ms"].append(float(block["total_ms"]))
            if rank != 1:
                top1 = block["results"][0] if block["results"] else {}
                metrics[mode]["misses"].append(
                    f"Q{idx} [{cat}] expected ({exp_rule}, {exp_res}) rank={rank}; got #1=({top1.get('rule_id')}, {top1.get('resource_name')})"
                )

    # Fair Cold vs Warm latency comparison strictly for retrieve_with_context()
    for q, *_ in BENCHMARK_CASES:
        redis_client.delete(make_embed_cache_key(q))

    cold_latencies: List[int] = []
    warm_latencies: List[int] = []
    kb_attached_ok = 0
    finding_cases = 0

    for query, exp_rule, exp_res, _cat in BENCHMARK_CASES:
        c_res = retrieve_with_context(query, limit=3, query_filter=q_filter)
        cold_latencies.append(c_res["total_ms"])
        w_res = retrieve_with_context(query, limit=3, query_filter=q_filter)
        warm_latencies.append(w_res["total_ms"])
        if exp_res is not None:
            finding_cases += 1
            attached_ids = {kb["rule_id"] for kb in w_res["attached_kb_rules"]}
            top_kb_ids = {h["rule_id"] for h in w_res["results"] if h.get("source_type") == "kb_rule"}
            if exp_rule in attached_ids or exp_rule in top_kb_ids:
                kb_attached_ok += 1

    print("=== RETRIEVAL QUALITY COMPARISON (12 Ground-Truth Queries) ===")
    for mode in ("dense", "sparse", "hybrid_rrf"):
        m = metrics[mode]
        hit1 = round(sum(m["hit1"]) / len(m["hit1"]) * 100, 1)
        rec3 = round(sum(m["rec3"]) / len(m["rec3"]) * 100, 1)
        mrr3 = round(sum(m["mrr3"]) / len(m["mrr3"]), 3)
        print(f"{mode:11s} | Hit@1: {hit1:5.1f}% | Recall@3: {rec3:5.1f}% | MRR@3: {mrr3:.3f}")

    print("\n=== RANK-1 MISS ANALYSIS (Why Each Single Mode Failed) ===")
    for mode in ("dense", "sparse", "hybrid_rrf"):
        print(f"[{mode.upper()}] non-Hit@1 count = {len(metrics[mode]['misses'])}")
        for msg in metrics[mode]["misses"]:
            print("  -", msg)

    print("\n=== END-TO-END LATENCY & CONTEXT ASSEMBLY (retrieve_with_context) ===")
    print(f"Cold Miss (Ollama + Qdrant + KB Attach) -> avg={round(statistics.mean(cold_latencies))}ms | median={round(statistics.median(cold_latencies))}ms")
    print(f"Warm Hit  (Redis DB 1 + Qdrant + KB)    -> avg={round(statistics.mean(warm_latencies))}ms | median={round(statistics.median(warm_latencies))}ms")
    print(f"Context Assembly KB Fix Coverage        -> {kb_attached_ok}/{finding_cases} resource findings had verified KB fix attached")


if __name__ == "__main__":
    main()
