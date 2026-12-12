import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import ChatMessage, ChatSession
from app.services.rag_cache import get_cache_redis


def _session_cache_key(session_id: str) -> str:
    return f"chat:sess:{session_id}"


def derive_session_title(first_message: str, max_len: int = 64) -> str:
    """Create a concise human-readable title from the opening user prompt."""
    cleaned = " ".join((first_message or "").strip().split())
    if not cleaned:
        return "New Chat"
    if len(cleaned) <= max_len:
        return cleaned
    truncated = cleaned[:max_len].rsplit(" ", 1)[0].strip()
    return f"{truncated or cleaned[:max_len]}..."


def trim_message_for_prompt(role: str, content: str) -> Dict[str, str]:
    """Keep past assistant tables compact when re-injecting into LLM history."""
    text = content or ""
    limit = settings.CHAT_HISTORY_MSG_CHAR_LIMIT
    if role == "assistant" and limit > 0 and len(text) > limit:
        text = f"{text[:limit].rstrip()}\n...[truncated from history]"
    return {"role": role, "content": text}


def _read_redis_session(session_id: str) -> Optional[Dict[str, Any]]:
    try:
        raw = get_cache_redis().get(_session_cache_key(session_id))
        if raw:
            return json.loads(raw)
    except Exception as exc:
        print(f"[WARN] Redis DB 1 chat memory read skipped: {exc}")
    return None


def _write_redis_session(
    session_id: str,
    user_id: int,
    running_summary: Optional[str],
    recent_messages: List[Dict[str, Any]],
) -> None:
    payload = {
        "user_id": user_id,
        "running_summary": running_summary,
        "recent_messages": recent_messages,
    }
    try:
        get_cache_redis().setex(
            _session_cache_key(session_id),
            settings.CHAT_SESSION_CACHE_TTL_SECONDS,
            json.dumps(payload),
        )
    except Exception as exc:
        print(f"[WARN] Redis DB 1 chat memory write skipped: {exc}")


def evict_session_cache(session_id: str) -> None:
    """Remove a chat session entry from Redis DB 1."""
    try:
        get_cache_redis().delete(_session_cache_key(session_id))
    except Exception as exc:
        print(f"[WARN] Redis DB 1 chat memory delete skipped: {exc}")


def update_cached_summary(session_id: str, running_summary: Optional[str]) -> None:
    """Patch running_summary inside an active Redis DB 1 entry without clobbering recent turns."""
    try:
        client = get_cache_redis()
        key = _session_cache_key(session_id)
        raw = client.get(key)
        if not raw:
            return
        payload = json.loads(raw)
        payload["running_summary"] = running_summary
        client.setex(key, settings.CHAT_SESSION_CACHE_TTL_SECONDS, json.dumps(payload))
    except Exception as exc:
        print(f"[WARN] Redis DB 1 chat summary patch skipped: {exc}")


def create_chat_session(db: Session, user_id: int, title: str = "New Chat") -> ChatSession:
    """Create and persist a new user-owned chat session."""
    sess = ChatSession(
        user_id=user_id,
        title=(title or "New Chat").strip()[:200] or "New Chat",
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)
    return sess


def get_owned_session(db: Session, session_id: str, user_id: int) -> Optional[ChatSession]:
    """Return a ChatSession only if it belongs to user_id."""
    return (
        db.query(ChatSession)
        .filter(ChatSession.session_id == session_id, ChatSession.user_id == user_id)
        .first()
    )


def list_chat_sessions(db: Session, user_id: int, limit: int = 40) -> List[ChatSession]:
    """List a user's recent chat sessions ordered newest-first."""
    return (
        db.query(ChatSession)
        .filter(ChatSession.user_id == user_id)
        .order_by(ChatSession.updated_at.desc())
        .limit(limit)
        .all()
    )


def rename_chat_session(
    db: Session,
    session_id: str,
    user_id: int,
    new_title: str,
) -> Optional[ChatSession]:
    """Rename a user-owned chat session."""
    sess = get_owned_session(db, session_id, user_id)
    if not sess:
        return None
    sess.title = (new_title or "New Chat").strip()[:200] or "New Chat"
    sess.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(sess)
    return sess


def delete_chat_session(db: Session, session_id: str, user_id: int) -> bool:
    """Delete a user-owned chat session from PostgreSQL and evict Redis DB 1 cache."""
    sess = get_owned_session(db, session_id, user_id)
    if not sess:
        return False
    db.delete(sess)
    db.commit()
    evict_session_cache(session_id)
    return True


def _load_recent_window_from_db(db: Session, session_id: str) -> List[Dict[str, Any]]:
    rows = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == session_id)
        .order_by(ChatMessage.id.desc())
        .limit(settings.CHAT_WINDOW_MESSAGES)
        .all()
    )
    rows.reverse()
    return [
        {"id": r.id, "role": r.role, "content": r.content}
        for r in rows
    ]


def get_prompt_memory(
    db: Session,
    session_id: str,
    user_id: int,
) -> Tuple[Optional[str], List[Dict[str, str]], bool]:
    """
    Cache-Aside lookup for AI prompt assembly:
    returns (running_summary, trimmed_recent_messages, redis_cache_hit).
    """
    cached = _read_redis_session(session_id)
    if cached and cached.get("user_id") == user_id:
        recent = [
            trim_message_for_prompt(m.get("role", "user"), m.get("content", ""))
            for m in (cached.get("recent_messages") or [])[-settings.CHAT_WINDOW_MESSAGES :]
        ]
        return cached.get("running_summary"), recent, True

    sess = get_owned_session(db, session_id, user_id)
    if not sess:
        return None, [], False

    recent_raw = _load_recent_window_from_db(db, session_id)
    _write_redis_session(session_id, user_id, sess.running_summary, recent_raw)
    recent = [trim_message_for_prompt(m["role"], m["content"]) for m in recent_raw]
    return sess.running_summary, recent, False


def append_chat_turn(
    db: Session,
    session_id: str,
    user_id: int,
    user_content: str,
    assistant_content: str,
    trace_json: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Persist one completed user + assistant turn to PostgreSQL, refresh the Redis DB 1
    sliding window, and return whether background summarization should be queued.
    """
    sess = get_owned_session(db, session_id, user_id)
    if not sess:
        raise ValueError("Chat session not found or unauthorized.")

    now = datetime.now(timezone.utc)
    if sess.title == "New Chat":
        sess.title = derive_session_title(user_content)

    user_msg = ChatMessage(
        session_id=session_id,
        role="user",
        content=user_content,
        created_at=now,
    )
    assistant_msg = ChatMessage(
        session_id=session_id,
        role="assistant",
        content=assistant_content,
        trace_json=trace_json,
        created_at=now,
    )
    db.add_all([user_msg, assistant_msg])
    sess.updated_at = now
    db.commit()
    db.refresh(user_msg)
    db.refresh(assistant_msg)

    recent_raw = _load_recent_window_from_db(db, session_id)
    _write_redis_session(session_id, user_id, sess.running_summary, recent_raw)

    unsummarized_total = (
        db.query(ChatMessage.id)
        .filter(
            ChatMessage.session_id == session_id,
            ChatMessage.id > sess.summarized_up_to_msg_id,
        )
        .count()
    )
    overflow_count = max(0, unsummarized_total - settings.CHAT_WINDOW_MESSAGES)
    return {
        "session_id": session_id,
        "title": sess.title,
        "user_msg_id": user_msg.id,
        "assistant_msg_id": assistant_msg.id,
        "needs_summary": overflow_count >= settings.CHAT_SUMMARY_TRIGGER,
        "overflow_count": overflow_count,
    }
