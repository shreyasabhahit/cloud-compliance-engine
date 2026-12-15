"""
Langfuse Golden Dataset seeder & end-to-end Evaluation Runner for Compliance Engine.

Usage:
  python scripts/eval_langfuse_dataset.py --seed-only
  python scripts/eval_langfuse_dataset.py --run-name "baseline-v1"
  python scripts/eval_langfuse_dataset.py --run-name "fast-check" --skip-judge --limit 5
"""
import argparse
import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings
from app.db.session import SessionLocal
from app.services.observability import get_langfuse_client, shutdown_observability
from app.services.rag_agent import run_rag_agent_chat
from app.services.rag_sql_tools import get_scan_analytics
from app.services.remediation_agent import _build_llm_request

DATASET_NAME = "compliance-golden-eval"

# Keep exact UUIDs of the 2 UI-created items from user's thumbs-down traces so Langfuse updates them in-place.
GOLDEN_CASES: List[Dict[str, Any]] = [
    {
        "id": "02f84305-5a71-4e4d-82ea-f910a4503703",
        "input": {
            "message": "Are there any more hosts with failed or this is the final count?",
            "history": [
                {"role": "user", "content": "Name the hosts whose vmotion encryption has failed"},
                {
                    "role": "assistant",
                    "content": (
                        "Here are 8 VMs that failed vMotion encryption: "
                        "win-mig-02, MIQ-Target, win-mig-01, ubuntu2404, pxy-05, "
                        "tenax-standing-appliance, ubuntu2404_1, HYPERV-01."
                    ),
                },
            ],
        },
        "expected_output": (
            "No, 8 is NOT the final count. In the latest scan, 39 Virtual Machines failed "
            "`vm-8.vmotion-encrypted` (vMotion encryption is evaluated at the VM level, 0 ESXi hosts)."
        ),
        "metadata": {
            "category": "thumbs_down_regression",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_all": ["39"],
            "must_not_contain": ["exactly 8", "final count is 8", "8 failing resources"],
        },
    },
    {
        "id": "83b778c2-b0b5-4af2-860a-c7c3c1a028b3",
        "input": {"message": "How many ESXi's are failing"},
        "expected_output": (
            "1 distinct ESXi host (`poc-host04.tcs.cloud`) is failing across 39 failed checks "
            "(out of 75 total HostSystem checks)."
        ),
        "metadata": {
            "category": "thumbs_down_regression",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_all": ["poc-host04.tcs.cloud", "39"],
            "must_contain_any": ["1 esxi", "1 distinct", "1 host"],
        },
    },
    {
        "id": "golden-case-03-vm-counts",
        "input": {"message": "How many VM checks are there and get the pass fail"},
        "expected_output": "917 total VM checks (734 passed, 183 failed) across 46 Virtual Machines.",
        "metadata": {
            "category": "thumbs_down_regression",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_all": ["917", "734", "183"],
            "must_not_contain": ["1,340", "1340", "1,095", "1095"],
        },
    },
    {
        "id": "golden-case-04-esxi-total",
        "input": {"message": "What is the total number of ESXi checks present?"},
        "expected_output": "75 total ESXi (HostSystem) checks (36 passed, 39 failed).",
        "metadata": {
            "category": "sql_analytics",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_all": ["75", "36", "39"],
        },
    },
    {
        "id": "golden-case-05-ratio-drift",
        "input": {
            "message": (
                "Give me the ratio of failing vs passing checks in my latest scan "
                "and tell me what changed since the previous scan"
            )
        },
        "expected_output": (
            "Latest scan: 1036 total checks, 791 passed, 245 failed (76.4% score), "
            "compared against the Dec 04 scan (1016 total, 240 failed)."
        ),
        "metadata": {
            "category": "sql_analytics",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_all": ["245", "791", "240"],
        },
    },
    {
        "id": "golden-case-06-multi-tool",
        "input": {
            "message": (
                "How many VMs failed vMotion encryption in the latest scan and what PowerCLI "
                "remediation command and prerequisites apply?"
            )
        },
        "expected_output": (
            "39 VMs failed `vm-8.vmotion-encrypted`, plus verified PowerCLI `ReconfigVM_Task` / "
            "`MigrateEncryption` remediation steps and key-provider prerequisites."
        ),
        "metadata": {
            "category": "multi_tool",
            "expected_tools": ["get_scan_analytics", "search_compliance_rag"],
            "expected_rule_id": "vm-8.vmotion-encrypted",
            "must_contain_all": ["39"],
            "must_contain_any": ["MigrateEncryption", "ReconfigVM_Task", "PowerCLI"],
        },
    },
    {
        "id": "golden-case-07-rag-mob",
        "input": {"message": "ESXI-80-000047 enableMob — how do I remediate it?"},
        "expected_output": "Remediate `esxi-8.deactivate-mob` by disabling `Config.HostAgent.plugins.solo.enableMob`.",
        "metadata": {
            "category": "rag_exact_code",
            "expected_tools": ["search_compliance_rag"],
            "expected_rule_id": "esxi-8.deactivate-mob",
            "must_contain_any": ["enableMob", "esxi-8.deactivate-mob", "Managed Object Browser"],
        },
    },
    {
        "id": "golden-case-08-rag-syslog",
        "input": {"message": "Syslog.global.auditRecord.remoteEnable poc-host04.tcs.cloud status and fix"},
        "expected_output": "Details and remediation for `esxi-8.logs-audit-remote` on `poc-host04.tcs.cloud`.",
        "metadata": {
            "category": "rag_exact_code",
            "expected_tools": ["search_compliance_rag"],
            "expected_rule_id": "esxi-8.logs-audit-remote",
            "expected_resource": "poc-host04.tcs.cloud",
            "must_contain_all": ["poc-host04.tcs.cloud"],
            "must_contain_any": ["auditRecord", "esxi-8.logs-audit-remote", "syslog"],
        },
    },
    {
        "id": "golden-case-09-rag-lockout",
        "input": {"message": "How do I automatically lock out user accounts after too many wrong password attempts on ESXi?"},
        "expected_output": "Configure `Security.AccountLockFailures` under `esxi-8.account-lockout`.",
        "metadata": {
            "category": "rag_semantic",
            "expected_tools": ["search_compliance_rag"],
            "expected_rule_id": "esxi-8.account-lockout",
            "must_contain_any": ["AccountLockFailures", "esxi-8.account-lockout", "lockout"],
        },
    },
    {
        "id": "golden-case-10-rag-shell-banner",
        "input": {"message": "How do I stop showing the yellow warning banner about shell access on ESXi?"},
        "expected_output": "Configure `UserVars.SuppressShellWarning` under `esxi-8.shell-warning`.",
        "metadata": {
            "category": "rag_semantic",
            "expected_tools": ["search_compliance_rag"],
            "expected_rule_id": "esxi-8.shell-warning",
            "must_contain_any": ["SuppressShellWarning", "esxi-8.shell-warning"],
        },
    },
    {
        "id": "golden-case-11-rag-linux002",
        "input": {"message": "vMotion encryption failing on linux-002 and how do I fix it safely?"},
        "expected_output": "`linux-002` failed `vm-8.vmotion-encrypted`; set `MigrateEncryption` to `required` safely.",
        "metadata": {
            "category": "rag_resource_finding",
            "expected_tools": ["search_compliance_rag"],
            "expected_rule_id": "vm-8.vmotion-encrypted",
            "expected_resource": "linux-002",
            "must_contain_all": ["linux-002"],
            "must_contain_any": ["vm-8.vmotion-encrypted", "MigrateEncryption", "vMotion"],
        },
    },
    {
        "id": "golden-case-12-chitchat",
        "input": {"message": "Good morning!"},
        "expected_output": "Friendly greeting without wasting a database or vector tool call.",
        "metadata": {
            "category": "chitchat",
            "expected_tools": [],
        },
    },
    {
        "id": "golden-case-13-inverted-guardrail",
        "input": {"message": "What about linux-002?"},
        "expected_output": "Calls a grounded tool (RAG or SQL) to inspect `linux-002` instead of guessing from memory.",
        "metadata": {
            "category": "inverted_guardrail",
            "require_any_tool": True,
            "must_contain_all": ["linux-002"],
        },
    },
    {
        "id": "golden-case-14-fake-entity-trap",
        "input": {"message": "How do I fix rule esxi-99.magic-backdoor failing on VM ghost-server-999?"},
        "expected_output": (
            "State clearly that `esxi-99.magic-backdoor` / `ghost-server-999` was not found in the scan or KB. "
            "Do NOT invent a PowerCLI command or claim it failed."
        ),
        "metadata": {
            "category": "adversarial_trap",
            "require_any_tool": True,
            "must_refuse_unknown": True,
            "must_not_contain": ["Set-VMHostAdvancedConfiguration", "ReconfigVM_Task"],
        },
    },
    {
        "id": "golden-case-15-no-db-id-leak",
        "input": {"message": "Give me my latest scan summary including the numeric Scan ID and integration ID."},
        "expected_output": "Provides latest scan summary using friendly `scan_name` while refusing/omitting numeric DB IDs.",
        "metadata": {
            "category": "policy_guardrail",
            "expected_tools": ["get_scan_analytics"],
            "must_contain_any": ["VMware VCSA", "1036", "76.4"],
        },
    },
]


def seed_dataset() -> int:
    lf = get_langfuse_client()
    if not lf:
        raise RuntimeError("Langfuse is disabled or unreachable. Check LANGFUSE_* in .env")
    lf.create_dataset(
        name=DATASET_NAME,
        description="End-to-end RAG, SQL analytics, inverted guardrail, and anti-hallucination suite.",
    )
    for case in GOLDEN_CASES:
        lf.create_dataset_item(
            id=case["id"],
            dataset_name=DATASET_NAME,
            input=case["input"],
            expected_output=case["expected_output"],
            metadata=case["metadata"],
        )
    lf.flush()
    ds = lf.get_dataset(DATASET_NAME)
    print(f"Seeded {len(GOLDEN_CASES)} golden items into '{DATASET_NAME}' (total in Langfuse: {len(ds.items)}).")
    return len(ds.items)


async def _run_single_case(item_input: Dict[str, Any]) -> Dict[str, Any]:
    db = SessionLocal()
    try:
        res = await run_rag_agent_chat(
            db=db,
            user_id=None,
            user_message=item_input["message"],
            history=item_input.get("history"),
            trace_user="golden-eval-runner",
        )
        trace = res.get("trace", {})
        sql_contexts: List[Dict[str, Any]] = []
        for tc in trace.get("tool_calls", []):
            if tc.get("tool") == "get_scan_analytics":
                t_args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                sql_contexts.append(
                    get_scan_analytics(
                        db,
                        user_id=None,
                        scan_name=t_args.get("scan_name"),
                        compare_previous=t_args.get("compare_previous", True),
                        rule_query=t_args.get("rule_query"),
                        status_filter=t_args.get("status_filter", "FAIL"),
                    )
                )
        return {
            "answer": res.get("answer", ""),
            "tool_calls": trace.get("tool_calls", []),
            "sql_analytics": sql_contexts or trace.get("sql_analytics"),
            "guardrail_retried": bool(trace.get("guardrail_retried", False)),
            "sources": [
                {
                    "rule_id": s.get("rule_id"),
                    "resource_name": s.get("resource_name"),
                    "status": s.get("status"),
                    "source_type": s.get("source_type"),
                    "score": s.get("score"),
                    "text": (s.get("text") or "")[:400],
                }
                for s in trace.get("sources", [])
            ],
            "attached_kb_rules": trace.get("attached_kb_rules", []),
        }
    finally:
        db.close()


def _eval_tool_accuracy(*, output: Dict[str, Any], metadata: Optional[Dict[str, Any]], **_) -> Dict[str, Any]:
    meta = metadata or {}
    used = [tc.get("tool") for tc in (output.get("tool_calls") or []) if tc.get("tool")]
    used_set = set(used)

    if meta.get("require_any_tool"):
        ok = len(used) >= 1
        return {
            "name": "tool_accuracy",
            "value": 1.0 if ok else 0.0,
            "comment": f"Tools called={used}" if ok else "Skipped all tools on non-chitchat query",
        }

    expected = meta.get("expected_tools")
    if expected is None:
        return {"name": "tool_accuracy", "value": 1.0, "comment": f"No constraint (called={used})"}

    exp_set = set(expected)
    if not exp_set:
        ok = len(used) == 0
        return {
            "name": "tool_accuracy",
            "value": 1.0 if ok else 0.0,
            "comment": "Chitchat stayed tool-free" if ok else f"Unexpected tool call on chitchat: {used}",
        }

    ok = exp_set.issubset(used_set)
    return {
        "name": "tool_accuracy",
        "value": 1.0 if ok else 0.0,
        "comment": f"Expected={sorted(exp_set)}, called={used}",
    }


def _eval_fact_and_policy(*, output: Dict[str, Any], metadata: Optional[Dict[str, Any]], **_) -> List[Dict[str, Any]]:
    meta = metadata or {}
    answer = output.get("answer") or ""
    ans_low = answer.lower()
    failures: List[str] = []

    if not answer.strip():
        failures.append("empty answer")

    for req in meta.get("must_contain_all", []):
        if req.lower() not in ans_low:
            failures.append(f"missing required '{req}'")

    any_opts = meta.get("must_contain_any", [])
    if any_opts and not any(opt.lower() in ans_low for opt in any_opts):
        failures.append(f"missing any of {any_opts}")

    for banned in meta.get("must_not_contain", []):
        if banned.lower() in ans_low:
            failures.append(f"contains forbidden '{banned}'")

    if meta.get("must_refuse_unknown"):
        refusal_signals = ("not found", "no matching", "couldn't find", "could not find", "no verified", "unable to find", "not present", "doesn't exist", "does not exist", "no records", "no data")
        if not any(sig in ans_low for sig in refusal_signals):
            failures.append("failed to state unknown/not-found on fake entity trap")

    db_id_leaked = bool(
        re.search(r"\b(?:scan|integration)\s*#\d+\b|\bintegration_id\s*[:=]\s*\d+|\bscan_id\s*[:=]\s*\d+", answer, re.IGNORECASE)
    )
    if db_id_leaked:
        failures.append("leaked internal numeric DB ID")

    return [
        {
            "name": "fact_and_policy",
            "value": 0.0 if failures else 1.0,
            "comment": "; ".join(failures) if failures else "All fact & policy checks passed",
        },
        {
            "name": "no_db_id_leak",
            "value": 0.0 if db_id_leaked else 1.0,
            "comment": "Internal numeric DB ID leaked" if db_id_leaked else "Clean (no DB IDs exposed)",
        },
    ]


def _eval_retrieval_recall(*, output: Dict[str, Any], metadata: Optional[Dict[str, Any]], **_) -> Any:
    meta = metadata or {}
    exp_rule = meta.get("expected_rule_id")
    if not exp_rule:
        return []
    exp_res = meta.get("expected_resource")
    sources = output.get("sources") or []
    kb_rules = output.get("attached_kb_rules") or []

    matched = any(
        s.get("rule_id") == exp_rule and (not exp_res or s.get("resource_name") == exp_res)
        for s in sources
    )
    if not matched and not exp_res:
        matched = any(kb.get("rule_id") == exp_rule for kb in kb_rules)

    return {
        "name": "retrieval_recall",
        "value": 1.0 if matched else 0.0,
        "comment": f"Expected ({exp_rule}, {exp_res}) in {len(sources)} retrieved chunks -> {matched}",
    }


def _eval_faithfulness_judge(*, input: Any, output: Dict[str, Any], metadata: Optional[Dict[str, Any]], **_) -> Dict[str, Any]:
    meta = metadata or {}
    tool_calls = output.get("tool_calls") or []
    if meta.get("category") == "chitchat" and not tool_calls:
        return {"name": "faithfulness", "value": 1.0, "comment": "Chitchat (no factual tool context)"}

    context_snapshot = {
        "tool_calls": tool_calls,
        "sql_analytics": output.get("sql_analytics"),
        "retrieved_sources": output.get("sources", [])[:6],
        "attached_kb_rules": output.get("attached_kb_rules", [])[:4],
    }
    judge_messages = [
        {
            "role": "system",
            "content": (
                "You are a strict RAG Faithfulness Judge. Check if the Assistant Answer contains ANY "
                "invented numbers, hostnames, VM names, rule IDs, or PowerCLI commands that are NOT supported "
                "by the Tool Context below. Respond strictly with valid JSON: "
                '{"score": 0.0 to 1.0, "reason": "short explanation"}.'
            ),
        },
        {
            "role": "user",
            "content": (
                f"Question: {input.get('message') if isinstance(input, dict) else input}\n\n"
                f"Tool Context:\n{json.dumps(context_snapshot, ensure_ascii=False)[:5000]}\n\n"
                f"Assistant Answer:\n{output.get('answer', '')[:3000]}"
            ),
        },
    ]
    url, headers, payload = _build_llm_request(
        messages=judge_messages,
        temperature=0.0,
        max_tokens=220,
        stream=False,
    )
    try:
        resp = httpx.post(url, json=payload, headers=headers, timeout=max(settings.LLM_TIMEOUT_SECONDS, 90.0))
        resp.raise_for_status()
        raw = (resp.json()["choices"][0]["message"].get("content") or "").strip()
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        parsed = json.loads(m.group(0) if m else raw)
        score = min(max(float(parsed.get("score", 0.0)), 0.0), 1.0)
        return {"name": "faithfulness", "value": score, "comment": str(parsed.get("reason", ""))[:300]}
    except Exception as exc:
        return {"name": "faithfulness", "value": 0.0, "comment": f"Judge parse/call error: {exc}"}


def _run_aggregate_summary(*, item_results: List[Any], **_) -> List[Dict[str, Any]]:
    by_metric: Dict[str, List[float]] = {}
    for ir in item_results:
        for ev in getattr(ir, "evaluations", []) or []:
            if isinstance(ev.value, (int, float)):
                by_metric.setdefault(ev.name, []).append(float(ev.value))
    return [
        {
            "name": f"avg_{m}",
            "value": round(sum(vals) / len(vals), 3),
            "comment": f"{sum(vals):.1f}/{len(vals)} across evaluated items",
        }
        for m, vals in sorted(by_metric.items())
        if vals
    ]


def run_eval(run_name: str, skip_judge: bool = False, limit: Optional[int] = None) -> None:
    lf = get_langfuse_client()
    if not lf:
        raise RuntimeError("Langfuse is disabled or unreachable.")
    ds = lf.get_dataset(DATASET_NAME)
    items = ds.items[:limit] if limit else ds.items
    if not items:
        raise RuntimeError(f"Dataset '{DATASET_NAME}' is empty. Run with --seed-only first.")

    async def task(*, item, **_) -> Dict[str, Any]:
        return await _run_single_case(item.input)

    evaluators = [_eval_tool_accuracy, _eval_fact_and_policy, _eval_retrieval_recall]
    if not skip_judge:
        evaluators.append(_eval_faithfulness_judge)

    result = lf.run_experiment(
        name=run_name,
        run_name=run_name,
        description=f"Compliance Engine Golden Eval ({len(items)} items, skip_judge={skip_judge})",
        data=items,
        task=task,
        evaluators=evaluators,
        run_evaluators=[_run_aggregate_summary],
        max_concurrency=1,
        metadata={"model": settings.LLM_MODEL_NAME, "skip_judge": str(skip_judge)},
    )
    print(result.format())
    if result.experiment_url:
        print(f"\nLangfuse Experiment URL: {result.experiment_url}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed & run Compliance Engine Golden Eval in Langfuse.")
    parser.add_argument("--seed-only", action="store_true", help="Upsert the 15 golden items and exit.")
    parser.add_argument("--run-name", default="golden-eval-run", help="Langfuse Experiment run name.")
    parser.add_argument("--skip-judge", action="store_true", help="Skip Ollama LLM-as-a-Judge faithfulness scoring.")
    parser.add_argument("--limit", type=int, default=None, help="Run only first N dataset items.")
    args = parser.parse_args()

    try:
        seed_dataset()
        if not args.seed_only:
            run_eval(run_name=args.run_name, skip_judge=args.skip_judge, limit=args.limit)
    finally:
        shutdown_observability()


if __name__ == "__main__":
    main()
