import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.services.chat_memory import trim_message_for_prompt
from app.services.observability import (
    extract_usage_details,
    get_managed_prompt,
    observe_span,
    safe_get_trace_id,
    safe_update_obs,
    trace_context_attrs,
)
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
                "(VMware VirtualMachine/HostSystem/vCenter/vSAN or OpenStack Nova/Glance/Neutron/Cinder/Keystone), "
                "top failing rules, complete lists of resources failing/passing a specific rule or topic (`rule_query`), "
                "and newly failed / resolved drift compared to the previous scan from PostgreSQL. ALWAYS use this for "
                "numbers, counts, totals, 'final count' checks, listing all affected resources for a rule, percentages, "
                "or scan-to-scan changes."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_name": {
                        "type": "string",
                        "description": "Optional friendly scan run name to match (omit for latest completed scan).",
                    },
                    "provider": {
                        "type": "string",
                        "enum": ["vmware", "openstack", "aws"],
                        "description": "Optional cloud provider filter (e.g. 'openstack' or 'vmware') when the user asks about a specific cloud.",
                    },
                    "compare_previous": {
                        "type": "boolean",
                        "description": "Whether to compute drift diff against the prior scan.",
                    },
                    "rule_query": {
                        "type": "string",
                        "description": (
                            "Optional control ID or topic keyword (e.g. 'vm-8.vmotion-encrypted', 'vmotion', "
                            "'ssh', 'syslog') to get exact counts and matching resources. Omit `rule_query` for "
                            "overall or per-resource-type counts (already included in `by_resource_type`)."
                        ),
                    },
                    "status_filter": {
                        "type": "string",
                        "enum": ["FAIL", "PASS", "ALL"],
                        "description": "Optional status filter when `rule_query` is provided (default FAIL).",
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
                "Run Hybrid vector + keyword search across VMware SCG 8.0 and OpenStack KB remediation guides "
                "(PowerCLI / OpenStack CLI fixes, downtime, prerequisites), compliance standard requirements "
                "(VMware-8.0, CIS, NIST, PCI-DSS, HIPAA, etc.), and live resource findings (VMs, hosts, images, "
                "volumes, security groups). Use this for how-to-fix questions, framework mappings, rationales, or "
                "specific resource failures."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Focused search query preserving exact hostnames, VM names, or control IDs.",
                    },
                    "provider": {
                        "type": "string",
                        "enum": ["vmware", "openstack"],
                        "description": "Optional cloud provider filter ('vmware' or 'openstack').",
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
    "You are an expert Multi-Cloud (VMware vSphere & OpenStack) Compliance Security Advisor.\n"
    "Always use your tools before answering questions about the user's scans, counts, hosts, VMs, images, volumes, security groups, or fixes:\n"
    "- Call `get_scan_analytics` for exact counts, scores, ratios, top failing controls, scan diffs, or listing ALL resources failing a control (pass `rule_query` and `provider` when specified).\n"
    "- Call `search_compliance_rag` for specific resource findings, control explanations, framework/STIG/PCI mappings, or PowerCLI / OpenStack CLI fixes.\n"
    "- You may call BOTH tools if the user asks for counts/affected lists plus remediation guidance.\n"
    "- NEVER treat the number of chunks returned by `search_compliance_rag` as a total or final count; use `get_scan_analytics` for exact counts or complete lists.\n"
    "Ground every number, hostname, resource name, status, and CLI/PowerCLI command strictly in tool outputs. Never invent commands or stats.\n"
    "Refer to scan runs by their friendly `scan_name` or timestamp — never show internal numeric database IDs (like Scan #10 or integration IDs).\n"
    "Answer concisely in clear GitHub-Flavored Markdown."
)


_CHITCHAT_FULLMATCH = re.compile(
    r"(?:"
    # Greetings (Rasa / BotFramework smalltalk greet)
    r"(?:hi+|hey+|hello+|hola|howdy|namaste|yo)(?:\s+(?:there|team|bot|ai|advisor))?|"
    r"good\s+(?:morning|afternoon|evening|night)|"
    r"(?:what'?s|whats)\s+up|sup|"
    r"how\s+(?:are\s+(?:you|u)|r\s+u|is\s+it\s+going|do\s+you\s+do)|"
    r"(?:nice|glad|pleased)\s+to\s+meet\s+(?:you|u)|"
    # Thanks & appreciation
    r"(?:ok(?:ay)?\s+)?(?:thanks?(?:\s+(?:a\s+lot|very\s+much|so\s+much|again))?|thank\s+(?:you|u)(?:\s+(?:very\s+much|so\s+much))?|thx|ty|tysm|(?:much\s+)?appreciate(?:d)?(?:\s+it)?)|"
    # Farewells & simple acknowledgements
    r"(?:good\s*)?bye+|see\s+(?:you|ya)(?:\s+soon|\s+later)?|cya|take\s+care|"
    r"ok(?:ay)?|kk?|got\s+it|understood|makes\s+sense|sounds\s+good|all\s+good|"
    r"cool|nice|great|awesome|perfect|alright|fine|no\s+problem|np|you'?re\s+welcome|"
    # Bot identity & capabilities
    r"(?:who|what)\s+are\s+(?:you|u)|what\s+is\s+(?:your|ur)\s+name|"
    r"are\s+(?:you|u)\s+(?:a\s+)?(?:bot|ai|human|robot)|"
    r"(?:what\s+can\s+(?:you|u)\s+do|how\s+can\s+(?:you|u)\s+help(?:\s+me)?|help(?:\s+me)?)"
    r")",
    re.IGNORECASE,
)


def _is_casual_chitchat(user_message: str) -> bool:
    """Return True only when the whole user message is brief smalltalk/greeting/help (fail-safe default)."""
    cleaned = re.sub(r"[^\w\s']", " ", (user_message or "").strip())
    cleaned = " ".join(cleaned.split())
    if not cleaned or len(cleaned.split()) > 8:
        return False
    return bool(_CHITCHAT_FULLMATCH.fullmatch(cleaned))


def _needs_grounded_tool(user_message: str, draft_text: str) -> bool:
    """Invert guardrail: require grounded tools for everything EXCEPT brief smalltalk without factual claims."""
    if re.search(r"\b\d+(?:,\d+)*(?:\.\d+)?%?\b", draft_text or "") and re.search(
        r"\b(pass|passed|fail|failed|checks?|vms?|hosts?|scan|score)\b",
        draft_text or "",
        re.IGNORECASE,
    ):
        return True
    if re.search(r"\b(?:vm|esxi|vcenter|vsan|guest)-\d+\.", draft_text or "", re.IGNORECASE):
        return True
    if re.search(
        r"\b(?:compute_instance|blockstorage|image|networking|objectstorage|identity)_[a-z0-9_]+",
        draft_text or "",
        re.IGNORECASE,
    ):
        return True
    return not _is_casual_chitchat(user_message)


def _merge_stream_tool_calls(
    acc: Dict[int, Dict[str, Any]],
    delta_tcs: List[Dict[str, Any]],
) -> None:
    """Accumulate streamed OpenAI delta.tool_calls fragments keyed by call index."""
    for tc in delta_tcs:
        idx = int(tc.get("index", 0))
        slot = acc.setdefault(
            idx,
            {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
        )
        if tc.get("id"):
            slot["id"] = tc["id"]
        fn = tc.get("function") or {}
        if fn.get("name"):
            slot["function"]["name"] += fn["name"]
        if fn.get("arguments"):
            slot["function"]["arguments"] += fn["arguments"]


async def _run_tool_selection_turn(
    client: httpx.AsyncClient,
    *,
    span_name: str,
    user_message: str,
    messages: List[Dict[str, Any]],
    llm_temp: float,
    max_tokens: int,
    prompt_client: Any,
    trace: Dict[str, Any],
    allow_guardrail_retry: bool = True,
) -> Dict[str, Any]:
    """Call LLM with tool_choice='auto'; retry once with 'required' if it skips tools on a factual turn."""
    async def _invoke(choice_mode: str, call_messages: List[Dict[str, Any]], obs_name: str) -> Dict[str, Any]:
        url, headers, payload = _build_llm_request(
            messages=call_messages,
            temperature=llm_temp,
            max_tokens=max_tokens,
            stream=False,
            tools=AGENT_TOOLS,
            tool_choice=choice_mode,
        )
        with observe_span(
            obs_name,
            as_type="generation",
            model=settings.LLM_MODEL_NAME,
            model_parameters={"temperature": llm_temp, "max_tokens": max_tokens, "tool_choice": choice_mode},
            input=call_messages,
            prompt=prompt_client,
        ) as gen_obs:
            t_llm = time.perf_counter()
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            trace["llm_ms"] += int((time.perf_counter() - t_llm) * 1000)

            resp_json = resp.json()
            choice_msg = resp_json["choices"][0]["message"]
            safe_update_obs(
                gen_obs,
                output=choice_msg,
                usage_details=extract_usage_details(resp_json),
            )
            return choice_msg

    choice_msg = await _invoke("auto", messages, span_name)
    tool_calls = choice_msg.get("tool_calls") or []
    if allow_guardrail_retry and not tool_calls and _needs_grounded_tool(
        user_message, choice_msg.get("content") or ""
    ):
        retry_messages = [
            *messages,
            {
                "role": "system",
                "content": (
                    "Guardrail: Never answer scan, count, check, VM, ESXi, or fix questions from memory or "
                    "prior chat turns. You must call the appropriate tool now."
                ),
            },
        ]
        trace["guardrail_retried"] = True
        choice_msg = await _invoke("required", retry_messages, f"{span_name}_guardrail_retry")
    return choice_msg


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
        with observe_span("tool:get_scan_analytics", as_type="tool", input=args) as obs:
            scan_name = args.get("scan_name")
            provider = args.get("provider")
            compare_prev = args.get("compare_previous", True)
            rule_query = args.get("rule_query")
            status_filter = args.get("status_filter", "FAIL")
            output = get_scan_analytics(
                db,
                user_id=user_id,
                scan_name=scan_name,
                provider=provider,
                compare_previous=compare_prev,
                rule_query=rule_query,
                status_filter=status_filter,
            )
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            trace["tool_calls"].append({"tool": tool_name, "args": args, "ms": elapsed_ms})
            sql_summary: Dict[str, Any] = {
                "scan_name": output.get("scan_name"),
                "score": output.get("overall_compliance_score"),
                "failed_checks": output.get("failed_checks"),
                "total_checks": output.get("total_checks"),
            }
            if output.get("rule_filter_results"):
                sql_summary["rule_filter_query"] = output["rule_filter_results"].get("query")
                sql_summary["rule_filter_total"] = output["rule_filter_results"].get("exact_total_matching")
            trace["sql_analytics"] = sql_summary
            safe_update_obs(obs, output=output, metadata={"ms": elapsed_ms})
            return json.dumps(output)

    if tool_name == "search_compliance_rag":
        query_text = args.get("query", "")
        limit = min(max(int(args.get("limit", 5) or 5), 1), 8)
        ret_input = {
            "query": query_text,
            "limit": limit,
            "provider": args.get("provider"),
            "status": args.get("status"),
            "resource_name": args.get("resource_name"),
            "source_types": args.get("source_types"),
        }
        with observe_span("tool:search_compliance_rag", as_type="retriever", input=ret_input) as obs:
            q_filter = build_qdrant_filter(
                user_id=user_id,
                source_types=args.get("source_types"),
                provider=args.get("provider"),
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
            safe_update_obs(
                obs,
                output={
                    "hits_count": len(res["results"]),
                    "kb_fixes_attached": len(res["attached_kb_rules"]),
                    "cache_hit": res.get("cache_hit"),
                    "matches": [
                        {
                            "rank": h.get("rank"),
                            "rule_id": h.get("rule_id"),
                            "resource": h.get("resource_name"),
                            "status": h.get("status"),
                            "source_type": h.get("source_type"),
                            "score": h.get("score"),
                        }
                        for h in res["results"]
                    ],
                    "kb_fix_rule_ids": [kb.get("rule_id") for kb in res["attached_kb_rules"]],
                },
                metadata={"ms": elapsed_ms},
            )
            compact_payload = {
                "is_complete_list": False,
                "returned_sample_count": len(res["results"]),
                "guardrail_note": (
                    "Top-K semantic sample ONLY — NEVER report `returned_sample_count` as a total or final count. "
                    "Call `get_scan_analytics` with `rule_query` for exact counts or complete failing resource lists."
                ),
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


def _load_advisor_prompt_config() -> tuple[str, Any, float, int, int]:
    """Load the live advisor prompt (with {{variables}}) and optional temperature/token limits from Langfuse."""
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    system_prompt_text, prompt_client = get_managed_prompt(
        "ai-advisor-compliance",
        fallback=SYSTEM_PROMPT,
        variables={
            "today_utc": today_utc,
            "supported_platforms": "VMware vSphere & OpenStack",
        },
    )
    cfg = getattr(prompt_client, "config", None)
    cfg = cfg if isinstance(cfg, dict) else {}
    try:
        temperature = float(cfg.get("temperature", 0.2))
    except (TypeError, ValueError):
        temperature = 0.2
    try:
        tool_max_tokens = int(cfg.get("tool_max_tokens", cfg.get("max_tokens", 1400)))
    except (TypeError, ValueError):
        tool_max_tokens = 1400
    try:
        stream_max_tokens = int(cfg.get("stream_max_tokens", cfg.get("max_tokens", 1600)))
    except (TypeError, ValueError):
        stream_max_tokens = 1600
    return system_prompt_text, prompt_client, temperature, tool_max_tokens, stream_max_tokens


def _build_agent_messages(
    user_message: str,
    history: Optional[List[Dict[str, str]]] = None,
    running_summary: Optional[str] = None,
    system_prompt: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Assemble LLM prompt using system instructions, optional session summary, and bounded recent window."""
    messages: List[Dict[str, Any]] = [{"role": "system", "content": system_prompt or SYSTEM_PROMPT}]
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
    session_id: Optional[str] = None,
    memory_cache_hit: Optional[bool] = None,
    trace_user: Optional[str] = None,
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
        "langfuse_trace_id": None,
    }

    system_prompt_text, prompt_client, llm_temp, tool_max_tokens, _ = _load_advisor_prompt_config()
    messages = _build_agent_messages(
        user_message=user_message,
        history=history,
        running_summary=running_summary,
        system_prompt=system_prompt_text,
    )

    answer_text = ""
    with trace_context_attrs(
        user_id=trace_user or (user_id if user_id is not None else "superadmin"),
        session_id=session_id,
        trace_name="ai_advisor_turn",
        tags=["compliance-rag"],
        metadata={"memory_cache_hit": memory_cache_hit},
    ):
        with observe_span("ai_advisor_turn", as_type="agent", input={"message": user_message}) as root_obs:
            trace["langfuse_trace_id"] = safe_get_trace_id()
            async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
                for _round in range(max_tool_rounds + 1):
                    is_last_round = _round == max_tool_rounds
                    if is_last_round:
                        url, headers, payload = _build_llm_request(
                            messages=messages,
                            temperature=llm_temp,
                            max_tokens=tool_max_tokens,
                            stream=False,
                        )
                        with observe_span(
                            f"llm_round_{_round + 1}",
                            as_type="generation",
                            model=settings.LLM_MODEL_NAME,
                            model_parameters={"temperature": llm_temp, "max_tokens": tool_max_tokens},
                            input=messages,
                            prompt=prompt_client,
                        ) as gen_obs:
                            t_llm = time.perf_counter()
                            resp = await client.post(url, json=payload, headers=headers)
                            resp.raise_for_status()
                            trace["llm_ms"] += int((time.perf_counter() - t_llm) * 1000)
                            resp_json = resp.json()
                            choice_msg = resp_json["choices"][0]["message"]
                            safe_update_obs(
                                gen_obs,
                                output=choice_msg,
                                usage_details=extract_usage_details(resp_json),
                            )
                    else:
                        choice_msg = await _run_tool_selection_turn(
                            client,
                            span_name=f"llm_round_{_round + 1}",
                            user_message=user_message,
                            messages=messages,
                            llm_temp=llm_temp,
                            max_tokens=tool_max_tokens,
                            prompt_client=prompt_client,
                            trace=trace,
                            allow_guardrail_retry=(_round == 0),
                        )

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

            safe_update_obs(root_obs, output=answer_text)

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
    session_id: Optional[str] = None,
    memory_cache_hit: Optional[bool] = None,
    trace_user: Optional[str] = None,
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
        "langfuse_trace_id": None,
    }

    system_prompt_text, prompt_client, llm_temp, tool_max_tokens, stream_max_tokens = (
        _load_advisor_prompt_config()
    )
    messages = _build_agent_messages(
        user_message=user_message,
        history=history,
        running_summary=running_summary,
        system_prompt=system_prompt_text,
    )
    collected_chunks: List[str] = []

    with trace_context_attrs(
        user_id=trace_user or (user_id if user_id is not None else "superadmin"),
        session_id=session_id,
        trace_name="ai_advisor_stream",
        tags=["compliance-rag", "sse"],
        metadata={"memory_cache_hit": memory_cache_hit},
    ):
        with observe_span("ai_advisor_stream", as_type="agent", input={"message": user_message}) as root_obs:
            trace["langfuse_trace_id"] = safe_get_trace_id()
            try:
                yield f"data: {json.dumps({'status': 'Selecting tool (SQL analytics vs Qdrant RAG)...'})}\n\n"

                async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
                    choice_msg = await _run_tool_selection_turn(
                        client,
                        span_name="llm_tool_selection",
                        user_message=user_message,
                        messages=messages,
                        llm_temp=llm_temp,
                        max_tokens=tool_max_tokens,
                        prompt_client=prompt_client,
                        trace=trace,
                        allow_guardrail_retry=True,
                    )

                    tool_calls = choice_msg.get("tool_calls") or []

                    if not tool_calls:
                        direct_content = (choice_msg.get("content") or "").strip()
                        if direct_content:
                            collected_chunks.append(direct_content)
                            yield f"data: {json.dumps({'delta': direct_content})}\n\n"
                        trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
                        safe_update_obs(root_obs, output=direct_content)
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

                    for _follow_round in range(max(max_tool_rounds, 1)):
                        is_final_round = _follow_round == max(max_tool_rounds, 1) - 1
                        yield f"data: {json.dumps({'trace': trace, 'status': 'Generating grounded answer...'})}\n\n"
                        url, headers, payload = _build_llm_request(
                            messages=messages,
                            temperature=llm_temp,
                            max_tokens=stream_max_tokens,
                            stream=True,
                            tools=None if is_final_round else AGENT_TOOLS,
                            tool_choice=None if is_final_round else "auto",
                        )
                        span_name = "llm_final_stream" if is_final_round else f"llm_stream_round_{_follow_round + 2}"
                        with observe_span(
                            span_name,
                            as_type="generation",
                            model=settings.LLM_MODEL_NAME,
                            model_parameters={
                                "temperature": llm_temp,
                                "max_tokens": stream_max_tokens,
                                "stream": True,
                            },
                            input=messages,
                            prompt=prompt_client,
                        ) as stream_obs:
                            first_token_at: Optional[datetime] = None
                            stream_usage: Optional[Dict[str, int]] = None
                            round_chunks: List[str] = []
                            streamed_tc_map: Dict[int, Dict[str, Any]] = {}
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
                                        chunk_usage = extract_usage_details(chunk)
                                        if chunk_usage:
                                            stream_usage = chunk_usage
                                        delta_obj = chunk.get("choices", [{}])[0].get("delta", {})
                                        if delta_obj.get("tool_calls"):
                                            _merge_stream_tool_calls(streamed_tc_map, delta_obj["tool_calls"])
                                        delta = delta_obj.get("content", "")
                                        if delta:
                                            if first_token_at is None:
                                                first_token_at = datetime.now(timezone.utc)
                                            round_chunks.append(delta)
                                            collected_chunks.append(delta)
                                            yield f"data: {json.dumps({'delta': delta})}\n\n"
                                    except json.JSONDecodeError:
                                        continue
                            trace["llm_ms"] += int((time.perf_counter() - t_stream) * 1000)
                            round_text = "".join(round_chunks).strip()
                            follow_tcs = [streamed_tc_map[k] for k in sorted(streamed_tc_map)]
                            safe_update_obs(
                                stream_obs,
                                output=follow_tcs if follow_tcs else round_text,
                                completion_start_time=first_token_at,
                                usage_details=stream_usage,
                            )

                        if follow_tcs and not is_final_round:
                            messages.append({
                                "role": "assistant",
                                "content": round_text,
                                "tool_calls": follow_tcs,
                            })
                            for tc in follow_tcs:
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
                            continue
                        break

                full_answer = "".join(collected_chunks).strip()
                if not full_answer:
                    fb_url, fb_headers, fb_payload = _build_llm_request(
                        messages=messages,
                        temperature=llm_temp,
                        max_tokens=stream_max_tokens,
                        stream=False,
                    )
                    async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as fb_client:
                        fb_resp = await fb_client.post(fb_url, json=fb_payload, headers=fb_headers)
                        fb_resp.raise_for_status()
                        fb_text = (fb_resp.json()["choices"][0]["message"].get("content") or "").strip()
                        if fb_text:
                            full_answer = fb_text
                            yield f"data: {json.dumps({'delta': fb_text})}\n\n"

                trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
                safe_update_obs(root_obs, output=full_answer)
                done_payload: Dict[str, Any] = {"done": True, "trace": trace}
                if on_finish and full_answer:
                    meta = on_finish(full_answer, trace)
                    if meta:
                        done_payload.update(meta)
                yield f"data: {json.dumps(done_payload)}\n\n"

            except Exception as exc:
                trace["total_ms"] = int((time.perf_counter() - t_start) * 1000)
                safe_update_obs(root_obs, level="ERROR", status_message=str(exc))
                yield f"data: {json.dumps({'delta': f'*(Error reaching AI service: {exc})*'})}\n\n"
                yield f"data: {json.dumps({'done': True, 'trace': trace})}\n\n"
