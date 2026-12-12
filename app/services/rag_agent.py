import json
import time
from typing import Any, Callable, Dict, List, Optional

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.services.chat_memory import trim_message_for_prompt
from app.services.rag_retriever import build_qdrant_filter, retrieve_with_context
from app.services.rag_sql_tools import get_scan_analytics
from app.services.remediation_agent import _build_llm_request

AGENT_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_scan_analytics",
            "description": (
                "Fetch exact compliance scan counts, overall compliance score, breakdown by resource type "
                "(VirtualMachine, HostSystem, vCenter, vSAN), top failing rules, and newly failed / resolved "
                "drift compared to the previous scan from PostgreSQL. Use this whenever the user asks for "
                "numbers, counts, totals, percentages, ratios, trends, summaries, or scan-to-scan changes."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_name": {
                        "type": "string",
                        "description": "Optional friendly scan run name to match (omit for latest completed scan).",
                    },
                    "compare_previous": {
                        "type": "boolean",
                        "description": "Whether to compute drift diff against the prior scan.",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_compliance_rag",
            "description": (
                "Run Hybrid vector + keyword search across VMware SCG 8.0 KB remediation guides "
                "(PowerCLI fixes, downtime, prerequisites), compliance standard requirements, and live "
                "resource findings (specific hosts/VMs). Use this for how-to-fix questions, STIG/PCI codes, "
                "rationales, or specific host/VM failures."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Focused search query preserving exact hostnames, VM names, or control IDs.",
                    },
                    "status": {
                        "type": "string",
                        "enum": ["FAIL", "PASS"],
                        "description": "Optional status filter for scan findings.",
                    },
                    "source_types": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["kb_rule", "standard_req", "scan_finding"],
                        },
                        "description": "Optional source buckets to restrict search.",
                    },
                    "resource_name": {
                        "type": "string",
                        "description": "Optional exact VM or ESXi hostname filter (e.g. linux-002, poc-host04.tcs.cloud).",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Number of top chunks to retrieve (1-8, default 5).",
                    },
                },
                "required": ["query"],
            },
        },
    },
]

SYSTEM_PROMPT = (
    "You are an expert VMware & Cloud Compliance Security Advisor.\n"
    "Always use your tools before answering questions about the user's scans, counts, hosts, VMs, or fixes:\n"
    "- Call `get_scan_analytics` for exact counts, scores, ratios, top failing controls, or scan diffs.\n"
    "- Call `search_compliance_rag` for specific VM/host findings, control explanations, STIG/PCI mappings, or PowerCLI fixes.\n"
    "- You may call BOTH tools if the user asks for an overview plus remediation guidance.\n"
    "Ground every number, hostname, status, and PowerCLI command strictly in tool outputs. Never invent commands or stats.\n"
    "Refer to scan runs by their friendly `scan_name` or timestamp — never show internal numeric database IDs (like Scan #10 or integration IDs).\n"
    "Answer concisely in clear GitHub-Flavored Markdown."
)


def _execute_tool(
    tool_name: str,
    raw_args: str,
    db: Session,
    user_id: Optional[int],
    trace: Dict[str, Any],
) -> str:
    """Execute one LLM-selected tool safely scoped to user_id and record observability trace."""
    t0 = time.perf_counter()
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) and raw_args.strip() else (raw_args or {})
    except Exception:
        args = {}

    if tool_name == "get_scan_analytics":
        scan_name = args.get("scan_name")
        compare_prev = args.get("compare_previous", True)
        output = get_scan_analytics(db, user_id=user_id, scan_name=scan_name, compare_previous=compare_prev)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        trace["tool_calls"].append({"tool": tool_name, "args": args, "ms": elapsed_ms})
        trace["sql_analytics"] = {
            "scan_name": output.get("scan_name"),
            "score": output.get("overall_compliance_score"),
            "failed_checks": output.get("failed_checks"),
            "total_checks": output.get("total_checks"),
        }
        return json.dumps(output)

    if tool_name == "search_compliance_rag":
        query_text = args.get("query", "")
        limit = min(max(int(args.get("limit", 5) or 5), 1), 8)
        q_filter = build_qdrant_filter(
            user_id=user_id,
            source_types=args.get("source_types"),
            status=args.get("status"),
            resource_name=args.get("resource_name"),
        )
        res = retrieve_with_context(query=query_text, limit=limit, query_filter=q_filter)
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        trace["tool_calls"].append({
            "tool": tool_name,
            "args": args,
            "ms": elapsed_ms,
            "cache_hit": res.get("cache_hit"),
        })
        trace["sources"].extend(res["results"])
        trace["attached_kb_rules"].extend(res["attached_kb_rules"])
        compact_payload = {
            "matches": [
                {
                    "rank": h["rank"],
                    "score": h["score"],
                    "source_type": h["source_type"],
                    "rule_id": h["rule_id"],
                    "resource_name": h["resource_name"],
                    "status": h["status"],
                    "text": h["text"],
                }
                for h in res["results"]
            ],
            "verified_kb_fixes": res["attached_kb_rules"],
        }
        return json.dumps(compact_payload)

    return json.dumps({"error": f"Unknown tool '{tool_name}'"})


def _build_agent_messages(
    user_message: str,
    history: Optional[List[Dict[str, str]]] = None,
    running_summary: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Assemble LLM prompt using system instructions, optional session summary, and bounded recent window."""
    messages: List[Dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    if running_summary and running_summary.strip():
        messages.append({
            "role": "system",
            "content": f"Summary of earlier conversation in this session:\n{running_summary.strip()}",
        })
    for msg in (history or [])[-settings.CHAT_WINDOW_MESSAGES :]:
        role = msg.get("role", "user")
        if role not in ("user", "assistant"):
            role = "user"
        messages.append(trim_message_for_prompt(role, msg.get("content", "")))
    messages.append({"role": "user", "content": user_message})
    return messages


async def run_rag_agent_chat(
    db: Session,
    user_id: Optional[int],
    user_message: str,
    history: Optional[List[Dict[str, str]]] = None,
    running_summary: Optional[str] = None,
    max_tool_rounds: int = 2,
) -> Dict[str, Any]:
    """
    Tool-calling Agentic RAG loop:
      1) LLM decides whether to call SQL analytics, Qdrant Hybrid RAG, or both
      2) Executes selected tools (RBAC-scoped to user_id)
      3) Generates a grounded answer with full source & latency trace
    """
    t_start = time.perf_counter()
    trace: Dict[str, Any] = {
        "tool_calls": [],
        "sources": [],
        "attached_kb_rules": [],
        "sql_analytics": None,
        "llm_ms": 0,
        "total_ms": 0,
    }

    messages = _build_agent_messages(
        user_message=user_message,
        history=history,
        running_summary=running_summary,
    )

    answer_text = ""
    async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
        for _round in range(max_tool_rounds + 1):
            is_last_round = _round == max_tool_rounds
            url, headers, payload = _build_llm_request(
                messages=messages,
                temperature=0.2,
                max_tokens=1400,
                stream=False,
                tools=None if is_last_round else AGENT_TOOLS,
                tool_choice=None if is_last_round else "auto",
            )
            t_llm = time.perf_counter()
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            trace["llm_ms"] += int((time.perf_counter() - t_llm) * 1000)

            choice_msg = resp.json()["choices"][0]["message"]
            tool_calls = choice_msg.get("tool_calls") or []

            if not tool_calls or is_last_round:
                answer_text = (choice_msg.get("content") or "").strip()
                break

            messages.append({
                "role": "assistant",
                "content": choice_msg.get("content") or "",
                "tool_calls": tool_calls,
            })

            for tc in tool_calls:
                fn = tc.get("function", {})
                tool_result = _execute_tool(
                    tool_name=fn.get("name", ""),
                    raw_args=fn.get("arguments", "{}"),
                    db=db,
                    user_id=user_id,
                    trace=trace,
                )
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id", ""),
                    "content": tool_result,
                })

    trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
    return {
        "answer": answer_text,
        "trace": trace,
    }


async def stream_rag_agent_chat(
    db: Session,
    user_id: Optional[int],
    user_message: str,
    history: Optional[List[Dict[str, str]]] = None,
    running_summary: Optional[str] = None,
    on_finish: Optional[Callable[[str, Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
    max_tool_rounds: int = 2,
):
    """
    Streaming SSE version of run_rag_agent_chat.
    Emits: status updates, full RAG/SQL trace event, token deltas, and final done event.
    """
    t_start = time.perf_counter()
    trace: Dict[str, Any] = {
        "tool_calls": [],
        "sources": [],
        "attached_kb_rules": [],
        "sql_analytics": None,
        "llm_ms": 0,
        "total_ms": 0,
    }

    messages = _build_agent_messages(
        user_message=user_message,
        history=history,
        running_summary=running_summary,
    )
    collected_chunks: List[str] = []

    try:
        yield f"data: {json.dumps({'status': 'Selecting tool (SQL analytics vs Qdrant RAG)...'})}\n\n"

        async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
            url, headers, payload = _build_llm_request(
                messages=messages,
                temperature=0.2,
                max_tokens=1400,
                stream=False,
                tools=AGENT_TOOLS,
                tool_choice="auto",
            )
            t_llm = time.perf_counter()
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            trace["llm_ms"] += int((time.perf_counter() - t_llm) * 1000)

            choice_msg = resp.json()["choices"][0]["message"]
            tool_calls = choice_msg.get("tool_calls") or []

            if not tool_calls:
                direct_content = (choice_msg.get("content") or "").strip()
                if direct_content:
                    collected_chunks.append(direct_content)
                    yield f"data: {json.dumps({'delta': direct_content})}\n\n"
                trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
                done_payload: Dict[str, Any] = {"done": True, "trace": trace}
                if on_finish and direct_content:
                    meta = on_finish(direct_content, trace)
                    if meta:
                        done_payload.update(meta)
                yield f"data: {json.dumps(done_payload)}\n\n"
                return

            messages.append({
                "role": "assistant",
                "content": choice_msg.get("content") or "",
                "tool_calls": tool_calls,
            })

            for tc in tool_calls:
                fn = tc.get("function", {})
                fn_name = fn.get("name", "")
                yield f"data: {json.dumps({'status': f'Executing {fn_name}...'})}\n\n"
                tool_result = _execute_tool(
                    tool_name=fn_name,
                    raw_args=fn.get("arguments", "{}"),
                    db=db,
                    user_id=user_id,
                    trace=trace,
                )
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id", ""),
                    "content": tool_result,
                })

            yield f"data: {json.dumps({'trace': trace, 'status': 'Generating grounded answer...'})}\n\n"
            url, headers, payload = _build_llm_request(
                messages=messages,
                temperature=0.2,
                max_tokens=1600,
                stream=True,
            )
            t_stream = time.perf_counter()
            async with client.stream("POST", url, json=payload, headers=headers) as stream_resp:
                stream_resp.raise_for_status()
                async for line in stream_resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                        delta = chunk.get("choices", [{}])[0].get("delta", {}).get("content", "")
                        if delta:
                            collected_chunks.append(delta)
                            yield f"data: {json.dumps({'delta': delta})}\n\n"
                    except json.JSONDecodeError:
                        continue
            trace["llm_ms"] += int((time.perf_counter() - t_stream) * 1000)

        trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
        done_payload: Dict[str, Any] = {"done": True, "trace": trace}
        full_answer = "".join(collected_chunks).strip()
        if on_finish and full_answer:
            meta = on_finish(full_answer, trace)
            if meta:
                done_payload.update(meta)
        yield f"data: {json.dumps(done_payload)}\n\n"

    except Exception as exc:
        trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
        yield f"data: {json.dumps({'delta': f'*(Error reaching AI service: {exc})*'})}\n\n"
        yield f"data: {json.dumps({'done': True, 'trace': trace})}\n\n"
