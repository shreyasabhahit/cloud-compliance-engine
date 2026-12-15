from typing import Any, Dict, List, Optional

import httpx

from app.celery_app import celery_app
from app.config import settings
from app.db.models import ChatMessage, ChatSession
from app.db.session import SessionLocal
from app.services.chat_memory import update_cached_summary
from app.services.observability import (
    extract_usage_details,
    flush_observability,
    observe_span,
    safe_update_obs,
    trace_context_attrs,
)
from app.services.remediation_agent import _build_llm_request

SUMMARY_SYSTEM_PROMPT = (
    "You are a concise memory compressor for a VMware & Cloud Compliance AI Advisor.\n"
    "Merge the previous conversation summary (if any) with the newly aged-out turns into compact bullet points "
    "(maximum ~250 words).\n"
    "Strictly preserve:\n"
    "- Exact VM names, ESXi hostnames, cluster names, and friendly scan names\n"
    "- Exact rule/control IDs (e.g., vm-8.vmotion-encrypted, ESXi-8.x) and pass/fail findings\n"
    "- Active user scope filters, constraints, or preferences stated earlier\n"
    "- Fixes or recommendations already given\n"
    "Omit conversational filler and large markdown tables."
)


def _format_messages_for_summary(messages: List[ChatMessage]) -> str:
    lines: List[str] = []
    for msg in messages:
        role_label = "User" if msg.role == "user" else "Advisor"
        content = (msg.content or "").strip()
        if len(content) > 1200:
            content = f"{content[:1200].rstrip()}...[truncated]"
        lines.append(f"{role_label}: {content}")
    return "\n\n".join(lines)


def _generate_rolling_summary(
    existing_summary: Optional[str],
    older_messages: List[ChatMessage],
) -> str:
    formatted_turns = _format_messages_for_summary(older_messages)
    user_prompt_parts: List[str] = []
    if existing_summary:
        user_prompt_parts.append(f"Previous Summary:\n{existing_summary.strip()}")
    user_prompt_parts.append(f"Newly Aged-Out Turns:\n{formatted_turns}")
    user_prompt_parts.append("Produce the updated concise summary bullet points:")

    llm_messages = [
        {"role": "system", "content": SUMMARY_SYSTEM_PROMPT},
        {"role": "user", "content": "\n\n".join(user_prompt_parts)},
    ]
    url, headers, payload = _build_llm_request(
        messages=llm_messages,
        temperature=0.1,
        max_tokens=380,
        stream=False,
    )
    with observe_span(
        "chat_memory_summarizer",
        as_type="generation",
        model=settings.LLM_MODEL_NAME,
        model_parameters={"temperature": 0.1, "max_tokens": 380},
        input=llm_messages,
    ) as gen_obs:
        with httpx.Client(timeout=max(settings.LLM_TIMEOUT_SECONDS, 120.0)) as client:
            resp = client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            resp_json = resp.json()
            summary = (resp_json["choices"][0]["message"].get("content") or "").strip()
        safe_update_obs(
            gen_obs,
            output=summary,
            usage_details=extract_usage_details(resp_json),
        )
    return summary or (existing_summary or "")


def enqueue_chat_summary(session_id: str) -> Optional[str]:
    """Queue background rolling summarization onto scans.heavy without delaying chat output."""
    if not settings.CELERY_ENABLED:
        return None
    try:
        async_result = summarize_chat_session.apply_async(
            args=[session_id],
            queue="scans.heavy",
        )
        return async_result.id
    except Exception as exc:
        print(f"[WARN] Could not queue chat summary task: {exc}")
        return None


@celery_app.task(
    name="app.tasks.chat_tasks.summarize_chat_session",
    bind=True,
    max_retries=1,
    soft_time_limit=180,
    time_limit=210,
)
def summarize_chat_session(self, session_id: str) -> Dict[str, Any]:
    """
    Fold aged-out chat messages (beyond CHAT_WINDOW_MESSAGES) into ChatSession.running_summary,
    advance summarized_up_to_msg_id in PostgreSQL, and patch Redis DB 1.
    """
    db = SessionLocal()
    try:
        sess = (
            db.query(ChatSession)
            .filter(ChatSession.session_id == session_id)
            .with_for_update(skip_locked=True)
            .first()
        )
        if not sess:
            return {"status": "skipped", "reason": "session_locked_or_missing"}

        unsummarized = (
            db.query(ChatMessage)
            .filter(
                ChatMessage.session_id == session_id,
                ChatMessage.id > sess.summarized_up_to_msg_id,
            )
            .order_by(ChatMessage.id.asc())
            .all()
        )

        evict_count = len(unsummarized) - settings.CHAT_WINDOW_MESSAGES
        if evict_count < settings.CHAT_SUMMARY_TRIGGER:
            return {"status": "skipped", "evict_count": max(0, evict_count)}

        older_messages = unsummarized[:evict_count]
        with trace_context_attrs(
            user_id=sess.user_id,
            session_id=session_id,
            trace_name="celery_chat_summary",
            tags=["celery", "chat-memory"],
        ):
            with observe_span(
                "summarize_chat_session",
                as_type="span",
                input={"session_id": session_id, "older_messages_count": len(older_messages)},
            ) as root_obs:
                new_summary = _generate_rolling_summary(sess.running_summary, older_messages)
                if not new_summary:
                    safe_update_obs(root_obs, level="WARNING", status_message="empty_summary")
                    return {"status": "skipped", "reason": "empty_summary"}

                sess.running_summary = new_summary
                sess.summarized_up_to_msg_id = older_messages[-1].id
                db.commit()

                update_cached_summary(session_id, new_summary)
                result = {
                    "status": "summarized",
                    "folded_messages": len(older_messages),
                    "watermark_msg_id": sess.summarized_up_to_msg_id,
                }
                safe_update_obs(root_obs, output=result)
                return result
    except (ConnectionError, TimeoutError, httpx.HTTPError) as exc:
        db.rollback()
        if self.request.retries < self.max_retries:
            raise self.retry(exc=exc, countdown=15)
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        flush_observability()
        db.close()
