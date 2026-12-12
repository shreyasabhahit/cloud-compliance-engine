import hashlib
import json
from typing import List, Optional, Tuple

import redis

from app.config import settings
from app.services.rag_ingest import embed_texts

_redis_client: Optional[redis.Redis] = None


def get_cache_redis() -> redis.Redis:
    """Return a reusable Redis DB 1 client for RAG caching (separate from Celery DB 0)."""
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.Redis.from_url(
            settings.get_redis_cache_url(),
            decode_responses=True,
            socket_connect_timeout=1.5,
            socket_timeout=2.0,
        )
    return _redis_client


def make_embed_cache_key(query_text: str) -> str:
    """Build a deterministic Redis key scoped by embedding model and normalized query text."""
    normalized = " ".join((query_text or "").strip().lower().split())
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"rag:emb:{settings.EMBEDDING_MODEL_NAME}:{digest}"


def get_or_create_query_embedding(query_text: str, ttl_seconds: int = 3600) -> Tuple[List[float], bool]:
    """
    Fetch the query embedding from Redis DB 1 if cached; otherwise call Ollama
    and cache the 2560-d vector with a TTL. Fails open to Ollama if Redis is down.
    """
    cache_key = make_embed_cache_key(query_text)
    client: Optional[redis.Redis] = None

    try:
        client = get_cache_redis()
        cached_raw = client.get(cache_key)
        if cached_raw:
            return json.loads(cached_raw), True
    except Exception as exc:
        print(f"[WARN] Redis DB 1 cache read skipped: {exc}")

    vec = embed_texts([query_text])[0]

    if client is not None:
        try:
            client.setex(cache_key, ttl_seconds, json.dumps(vec))
        except Exception as exc:
            print(f"[WARN] Redis DB 1 cache write skipped: {exc}")

    return vec, False
