from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_active_user
from app.config import settings
from app.db.models import ChatMessage, ChatSession, User
from app.db.session import get_db
from app.services.chat_memory import (
    append_chat_turn,
    create_chat_session,
    delete_chat_session,
    get_owned_session,
    get_prompt_memory,
    list_chat_sessions,
    rename_chat_session,
)
from app.services.observability import is_langfuse_active, record_trace_score
from app.services.rag_agent import run_rag_agent_chat, stream_rag_agent_chat
from app.services.rag_store import get_qdrant_client
from app.tasks.chat_tasks import enqueue_chat_summary

router = APIRouter(prefix="/api/v1/ai", tags=["AI Security Advisor (RAG)"])


class ChatHistoryItem(BaseModel):
    role: str
    content: str


class AIChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    session_id: Optional[str] = None
    conversation_history: List[ChatHistoryItem] = Field(default_factory=list)


class SessionRenameRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)


class AIFeedbackRequest(BaseModel):
    trace_id: str = Field(..., min_length=1, max_length=128)
    score: Literal[0, 1]
    comment: Optional[str] = Field(default=None, max_length=500)
    session_id: Optional[str] = Field(default=None, max_length=128)


def _serialize_session_summary(sess: ChatSession, message_count: int = 0) -> Dict[str, Any]:
    return {
        "session_id": sess.session_id,
        "title": sess.title,
        "has_summary": bool(sess.running_summary),
        "message_count": message_count,
        "created_at": sess.created_at.isoformat() if sess.created_at else None,
        "updated_at": sess.updated_at.isoformat() if sess.updated_at else None,
    }


def _resolve_session_and_context(
    db: Session,
    owner_user_id: int,
    session_id: Optional[str],
):
    if session_id and session_id.strip():
        sess = get_owned_session(db, session_id.strip(), owner_user_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Chat session not found")
        running_summary, recent_history, memory_cache_hit = get_prompt_memory(
            db, sess.session_id, owner_user_id
        )
        return sess, running_summary, recent_history, memory_cache_hit

    sess = create_chat_session(db, owner_user_id)
    return sess, None, [], False


def _persist_completed_turn(
    db: Session,
    session_id: str,
    owner_user_id: int,
    user_message: str,
    assistant_answer: str,
    trace: Dict[str, Any],
) -> Dict[str, Any]:
    turn_meta = append_chat_turn(
        db=db,
        session_id=session_id,
        user_id=owner_user_id,
        user_content=user_message,
        assistant_content=assistant_answer,
        trace_json=trace,
    )
    if turn_meta.get("needs_summary"):
        enqueue_chat_summary(session_id)
    return {
        "session_id": session_id,
        "title": turn_meta["title"],
    }


@router.get("/status", response_model=Dict[str, Any])
def get_rag_status(current_user: User = Depends(get_current_active_user)):
    """Return live Qdrant collection stats & model config for the AI Advisor header."""
    points_count = None
    qdrant_status = "offline"
    try:
        info = get_qdrant_client().get_collection(settings.QDRANT_COLLECTION)
        points_count = info.points_count
        qdrant_status = str(info.status)
    except Exception as exc:
        qdrant_status = f"error: {exc}"

    return {
        "collection": settings.QDRANT_COLLECTION,
        "qdrant_status": qdrant_status,
        "points_count": points_count,
        "embedding_model": settings.EMBEDDING_MODEL_NAME,
        "embedding_dim": settings.EMBEDDING_DIM,
        "llm_model": settings.LLM_MODEL_NAME,
        "langfuse_enabled": is_langfuse_active(),
    }


@router.get("/sessions", response_model=List[Dict[str, Any]])
def get_ai_sessions(
    limit: int = Query(40, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List saved AI Advisor chat sessions owned by the current user, newest first."""
    sessions = list_chat_sessions(db, current_user.user_id, limit=limit)
    if not sessions:
        return []

    session_ids = [s.session_id for s in sessions]
    counts = dict(
        db.query(ChatMessage.session_id, func.count(ChatMessage.id))
        .filter(ChatMessage.session_id.in_(session_ids))
        .group_by(ChatMessage.session_id)
        .all()
    )
    return [
        _serialize_session_summary(s, counts[s.session_id])
        for s in sessions
        if counts.get(s.session_id, 0) > 0
    ]


@router.get("/sessions/{session_id}", response_model=Dict[str, Any])
def get_ai_session_detail(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Load full persisted messages and RAG traces for one owned chat session."""
    sess = get_owned_session(db, session_id, current_user.user_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")

    rows = (
        db.query(ChatMessage)
        .filter(ChatMessage.session_id == sess.session_id)
        .order_by(ChatMessage.id.asc())
        .all()
    )
    return {
        "session_id": sess.session_id,
        "title": sess.title,
        "running_summary": sess.running_summary,
        "created_at": sess.created_at.isoformat() if sess.created_at else None,
        "updated_at": sess.updated_at.isoformat() if sess.updated_at else None,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "trace": m.trace_json,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in rows
        ],
    }


@router.patch("/sessions/{session_id}", response_model=Dict[str, Any])
def patch_ai_session_title(
    session_id: str,
    req: SessionRenameRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Rename a user-owned AI Advisor chat session."""
    sess = rename_chat_session(db, session_id, current_user.user_id, req.title)
    if not sess:
        raise HTTPException(status_code=404, detail="Chat session not found")

    msg_count = (
        db.query(func.count(ChatMessage.id))
        .filter(ChatMessage.session_id == sess.session_id)
        .scalar()
        or 0
    )
    return _serialize_session_summary(sess, msg_count)


@router.delete("/sessions/{session_id}", response_model=Dict[str, Any])
def delete_ai_session(
    session_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Delete a user-owned AI Advisor chat session from PostgreSQL and Redis DB 1."""
    deleted = delete_chat_session(db, session_id, current_user.user_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Chat session not found")
    return {"status": "deleted", "session_id": session_id}


@router.post("/chat", response_model=Dict[str, Any])
async def ai_rag_chat(
    req: AIChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Non-streaming Agentic RAG endpoint backed by Redis DB 1 + PostgreSQL chat memory."""
    tool_scope_uid = current_user.user_id if current_user.role != "superadmin" else None
    owner_uid = current_user.user_id
    sess, running_summary, recent_history, memory_cache_hit = _resolve_session_and_context(
        db, owner_uid, req.session_id
    )

    result = await run_rag_agent_chat(
        db=db,
        user_id=tool_scope_uid,
        user_message=req.message,
        history=recent_history,
        running_summary=running_summary,
        session_id=sess.session_id,
        memory_cache_hit=memory_cache_hit,
        trace_user=current_user.user_email,
    )
    result["trace"]["memory_cache_hit"] = memory_cache_hit
    persisted = _persist_completed_turn(
        db=db,
        session_id=sess.session_id,
        owner_user_id=owner_uid,
        user_message=req.message,
        assistant_answer=result.get("answer", ""),
        trace=result.get("trace", {}),
    )
    result.update(persisted)
    return result


@router.post("/chat/stream")
async def ai_rag_chat_stream(
    req: AIChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Streaming SSE Agentic RAG endpoint backed by Redis DB 1 + PostgreSQL chat memory."""
    tool_scope_uid = current_user.user_id if current_user.role != "superadmin" else None
    owner_uid = current_user.user_id
    sess, running_summary, recent_history, memory_cache_hit = _resolve_session_and_context(
        db, owner_uid, req.session_id
    )

    def _on_stream_finish(full_answer: str, trace: Dict[str, Any]) -> Dict[str, Any]:
        trace["memory_cache_hit"] = memory_cache_hit
        return _persist_completed_turn(
            db=db,
            session_id=sess.session_id,
            owner_user_id=owner_uid,
            user_message=req.message,
            assistant_answer=full_answer,
            trace=trace,
        )

    generator = stream_rag_agent_chat(
        db=db,
        user_id=tool_scope_uid,
        user_message=req.message,
        history=recent_history,
        running_summary=running_summary,
        on_finish=_on_stream_finish,
        session_id=sess.session_id,
        memory_cache_hit=memory_cache_hit,
        trace_user=current_user.user_email,
    )
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/feedback", response_model=Dict[str, Any])
def submit_ai_feedback(
    req: AIFeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Record online thumbs-up/down feedback on a Langfuse trace and persist it on the chat message."""
    clean_trace_id = req.trace_id.strip()
    clean_comment = req.comment.strip() if req.comment and req.comment.strip() else None

    if req.session_id and req.session_id.strip():
        sess = get_owned_session(db, req.session_id.strip(), current_user.user_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Chat session not found")
        assistant_rows = (
            db.query(ChatMessage)
            .filter(
                ChatMessage.session_id == sess.session_id,
                ChatMessage.role == "assistant",
            )
            .order_by(ChatMessage.id.desc())
            .all()
        )
        for msg in assistant_rows:
            t_json = msg.trace_json if isinstance(msg.trace_json, dict) else {}
            if t_json.get("langfuse_trace_id") == clean_trace_id:
                msg.trace_json = {
                    **t_json,
                    "user_feedback": {
                        "score": req.score,
                        "comment": clean_comment,
                    },
                }
                db.commit()
                break

    # Deterministic score_id makes changing 👍 <-> 👎 on the same turn update in-place in Langfuse.
    recorded = record_trace_score(
        trace_id=clean_trace_id,
        name="user_feedback",
        value=float(req.score),
        comment=clean_comment,
        data_type="NUMERIC",
        score_id=f"fb-{current_user.user_id}-{clean_trace_id}",
    )
    return {
        "status": "recorded" if recorded else "saved_locally",
        "trace_id": clean_trace_id,
        "score": req.score,
        "comment": clean_comment,
        "langfuse_recorded": recorded,
    }
