from contextlib import contextmanager, nullcontext
from typing import Any, Dict, Iterator, List, Optional

from app.config import settings

_langfuse_client: Any = None
_langfuse_init_failed: bool = False


def is_langfuse_active() -> bool:
    """Return True only when Langfuse is enabled and configured with credentials."""
    return bool(
        settings.LANGFUSE_ENABLED
        and (settings.LANGFUSE_PUBLIC_KEY or "").strip()
        and (settings.LANGFUSE_SECRET_KEY or "").strip()
        and (settings.LANGFUSE_HOST or "").strip()
    )


def get_langfuse_client() -> Optional[Any]:
    """Lazily initialize a singleton Langfuse v5 client; fails open if offline or unconfigured."""
    global _langfuse_client, _langfuse_init_failed
    if not is_langfuse_active() or _langfuse_init_failed:
        return None
    if _langfuse_client is not None:
        return _langfuse_client

    try:
        from langfuse import Langfuse

        _langfuse_client = Langfuse(
            public_key=settings.LANGFUSE_PUBLIC_KEY.strip(),
            secret_key=settings.LANGFUSE_SECRET_KEY.strip(),
            base_url=settings.LANGFUSE_HOST.strip().rstrip("/"),
            timeout=5,
            tracing_enabled=True,
            environment=settings.LANGFUSE_ENVIRONMENT,
            release=settings.APP_VERSION,
        )
        return _langfuse_client
    except Exception as exc:
        _langfuse_init_failed = True
        print(f"[WARN] Langfuse client disabled (fail-open): {exc}")
        return None


@contextmanager
def trace_context_attrs(
    user_id: Optional[Any] = None,
    session_id: Optional[str] = None,
    trace_name: Optional[str] = None,
    tags: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Iterator[None]:
    """Attach user_id, session_id, tags, and trace_name to all nested Langfuse spans."""
    if not get_langfuse_client():
        yield
        return

    try:
        from langfuse import propagate_attributes

        kwargs: Dict[str, Any] = {}
        if user_id is not None:
            kwargs["user_id"] = str(user_id)
        if session_id:
            kwargs["session_id"] = str(session_id)
        if trace_name:
            kwargs["trace_name"] = trace_name
        if tags:
            kwargs["tags"] = tags
        if metadata:
            kwargs["metadata"] = {str(k): str(v) for k, v in metadata.items() if v is not None}

        with propagate_attributes(**kwargs):
            yield
    except Exception as exc:
        print(f"[WARN] Langfuse attribute propagation skipped: {exc}")
        yield


def observe_span(
    name: str,
    as_type: str = "span",
    **kwargs: Any,
):
    """
    Start a Langfuse observation context manager ('agent', 'generation', 'retriever', 'tool', 'span')
    or return a zero-overhead nullcontext when Langfuse is disabled.
    """
    client = get_langfuse_client()
    if not client:
        return nullcontext(None)
    try:
        return client.start_as_current_observation(name=name, as_type=as_type, **kwargs)
    except Exception as exc:
        print(f"[WARN] Langfuse observation '{name}' skipped: {exc}")
        return nullcontext(None)


def safe_update_obs(obs: Any, **kwargs: Any) -> None:
    """Safely update an active Langfuse observation without ever breaking app execution."""
    if obs is None:
        return
    try:
        clean = {k: v for k, v in kwargs.items() if v is not None}
        if clean:
            obs.update(**clean)
    except Exception as exc:
        print(f"[WARN] Langfuse observation update skipped: {exc}")


def safe_get_trace_id() -> Optional[str]:
    """Return the active Langfuse trace ID if currently inside a traced operation."""
    client = get_langfuse_client()
    if not client:
        return None
    try:
        return client.get_current_trace_id()
    except Exception:
        return None


def extract_usage_details(resp_json: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """Normalize OpenAI/Ollama token counts into Langfuse usage_details format."""
    usage = resp_json.get("usage") if isinstance(resp_json, dict) else None
    if not isinstance(usage, dict):
        return None
    out: Dict[str, int] = {}
    if isinstance(usage.get("prompt_tokens"), int):
        out["input"] = usage["prompt_tokens"]
    if isinstance(usage.get("completion_tokens"), int):
        out["output"] = usage["completion_tokens"]
    if isinstance(usage.get("total_tokens"), int):
        out["total"] = usage["total_tokens"]
    return out or None


def record_trace_score(
    trace_id: str,
    name: str,
    value: float,
    comment: Optional[str] = None,
    data_type: str = "NUMERIC",
    score_id: Optional[str] = None,
) -> bool:
    """Attach a user feedback or evaluation score to a Langfuse trace ID."""
    client = get_langfuse_client()
    if not client or not trace_id:
        return False
    try:
        kwargs: Dict[str, Any] = {
            "trace_id": trace_id,
            "name": name,
            "value": value,
            "data_type": data_type,
            "comment": comment,
        }
        if score_id:
            kwargs["score_id"] = score_id
        client.create_score(**kwargs)
        client.flush()
        return True
    except Exception as exc:
        print(f"[WARN] Langfuse score upload skipped: {exc}")
        return False


def get_managed_prompt(
    name: str,
    fallback: str,
    *,
    label: str = "production",
    cache_ttl_seconds: int = 60,
    variables: Optional[Dict[str, Any]] = None,
) -> tuple[str, Any]:
    """
    Fetch a versioned text prompt from Langfuse (cached in-memory for cache_ttl_seconds).
    Returns (compiled_text, prompt_client_or_None) and safely falls back to `fallback`.
    """
    client = get_langfuse_client()
    if not client:
        return fallback, None
    try:
        prompt_client = client.get_prompt(
            name,
            label=label,
            type="text",
            cache_ttl_seconds=cache_ttl_seconds,
            fallback=fallback,
        )
        compiled = prompt_client.compile(**(variables or {}))
        if getattr(prompt_client, "is_fallback", False):
            return compiled, None
        return compiled, prompt_client
    except Exception as exc:
        print(f"[WARN] Langfuse prompt '{name}' fetch skipped, using fallback: {exc}")
        return fallback, None


def flush_observability() -> None:
    client = get_langfuse_client()
    if client:
        try:
            client.flush()
        except Exception:
            pass


def shutdown_observability() -> None:
    global _langfuse_client
    if _langfuse_client is not None:
        try:
            _langfuse_client.shutdown()
        except Exception:
            pass
        _langfuse_client = None
