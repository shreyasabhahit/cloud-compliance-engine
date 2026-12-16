import time
from typing import Any, Dict, List, Optional

from qdrant_client import models

from app.config import settings
from app.services.rag_cache import get_or_create_query_embedding
from app.services.rag_ingest import text_to_sparse_vector
from app.services.rag_store import get_qdrant_client

QUANTIZATION_SEARCH_PARAMS = models.SearchParams(
    quantization=models.QuantizationSearchParams(
        ignore=False,
        rescore=True,
        oversampling=2.0,
    )
)


def build_qdrant_filter(
    user_id: Optional[int] = None,
    source_types: Optional[List[str]] = None,
    provider: Optional[str] = None,
    scan_id: Optional[int] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    resource_name: Optional[str] = None,
) -> Optional[models.Filter]:
    """
    Build a Qdrant pre-filter using payload indexes.
    Note: Global rules (kb_rule / standard_req) have no user_id; user-owned scan_finding
    rows require matching user_id when user_id is supplied.
    """
    must_conditions: List[Any] = []

    if source_types:
        must_conditions.append(
            models.FieldCondition(key="source_type", match=models.MatchAny(any=source_types))
        )
    if provider:
        must_conditions.append(
            models.FieldCondition(key="provider", match=models.MatchValue(value=provider))
        )
    if scan_id is not None:
        must_conditions.append(
            models.FieldCondition(key="scan_id", match=models.MatchValue(value=scan_id))
        )
    if status:
        must_conditions.append(
            models.FieldCondition(key="status", match=models.MatchValue(value=status))
        )
    if severity:
        must_conditions.append(
            models.FieldCondition(key="severity", match=models.MatchValue(value=severity))
        )
    if resource_name:
        must_conditions.append(
            models.FieldCondition(key="resource_name", match=models.MatchValue(value=resource_name))
        )

    if user_id is not None:
        must_conditions.append(
            models.Filter(
                should=[
                    models.FieldCondition(key="user_id", match=models.MatchValue(value=user_id)),
                    models.FieldCondition(
                        key="source_type",
                        match=models.MatchAny(any=["kb_rule", "standard_req", "custom_doc"]),
                    ),
                ]
            )
        )

    return models.Filter(must=must_conditions) if must_conditions else None


def _format_hits(points: List[Any]) -> List[Dict[str, Any]]:
    formatted: List[Dict[str, Any]] = []
    for idx, pt in enumerate(points, start=1):
        payload = pt.payload or {}
        formatted.append({
            "rank": idx,
            "score": round(float(pt.score), 5),
            "point_id": str(pt.id),
            "source_type": payload.get("source_type"),
            "rule_id": payload.get("rule_id"),
            "resource_name": payload.get("resource_name"),
            "status": payload.get("status"),
            "severity": payload.get("severity"),
            "text": payload.get("text", ""),
        })
    return formatted


def search_dense(
    query: str,
    limit: int = 5,
    query_filter: Optional[models.Filter] = None,
) -> Dict[str, Any]:
    """Semantic search using dense (2560-d) vectors with int8 quantization + float32 rescore."""
    t0 = time.perf_counter()
    dense_vec, cache_hit = get_or_create_query_embedding(query)
    t_embed = time.perf_counter()

    qdrant = get_qdrant_client()
    res = qdrant.query_points(
        collection_name=settings.QDRANT_COLLECTION,
        query=dense_vec,
        using="dense",
        query_filter=query_filter,
        limit=limit,
        search_params=QUANTIZATION_SEARCH_PARAMS,
        with_payload=True,
    )
    t_end = time.perf_counter()
    return {
        "mode": "dense",
        "cache_hit": cache_hit,
        "embed_ms": int((t_embed - t0) * 1000),
        "qdrant_ms": int((t_end - t_embed) * 1000),
        "total_ms": int((t_end - t0) * 1000),
        "results": _format_hits(res.points),
    }


def search_sparse(
    query: str,
    limit: int = 5,
    query_filter: Optional[models.Filter] = None,
) -> Dict[str, Any]:
    """Exact keyword / ID search using IDF-weighted sparse vectors."""
    t0 = time.perf_counter()
    sparse_vec = text_to_sparse_vector(query)

    qdrant = get_qdrant_client()
    res = qdrant.query_points(
        collection_name=settings.QDRANT_COLLECTION,
        query=sparse_vec,
        using="sparse",
        query_filter=query_filter,
        limit=limit,
        with_payload=True,
    )
    t_end = time.perf_counter()
    return {
        "mode": "sparse",
        "embed_ms": 0,
        "qdrant_ms": int((t_end - t0) * 1000),
        "total_ms": int((t_end - t0) * 1000),
        "results": _format_hits(res.points),
    }


def search_hybrid_rrf(
    query: str,
    limit: int = 5,
    prefetch_limit: int = 20,
    query_filter: Optional[models.Filter] = None,
) -> Dict[str, Any]:
    """
    Production Hybrid Search: runs Dense (semantic) + Sparse (exact keyword/IDF)
    in parallel inside Qdrant and merges rankings with Reciprocal Rank Fusion (RRF).
    """
    t0 = time.perf_counter()
    dense_vec, cache_hit = get_or_create_query_embedding(query)
    sparse_vec = text_to_sparse_vector(query)
    t_embed = time.perf_counter()

    qdrant = get_qdrant_client()
    res = qdrant.query_points(
        collection_name=settings.QDRANT_COLLECTION,
        prefetch=[
            models.Prefetch(
                query=dense_vec,
                using="dense",
                filter=query_filter,
                limit=prefetch_limit,
                params=QUANTIZATION_SEARCH_PARAMS,
            ),
            models.Prefetch(
                query=sparse_vec,
                using="sparse",
                filter=query_filter,
                limit=prefetch_limit,
            ),
        ],
        query=models.FusionQuery(fusion=models.Fusion.RRF),
        limit=limit,
        with_payload=True,
    )
    t_end = time.perf_counter()
    return {
        "mode": "hybrid_rrf",
        "cache_hit": cache_hit,
        "embed_ms": int((t_embed - t0) * 1000),
        "qdrant_ms": int((t_end - t_embed) * 1000),
        "total_ms": int((t_end - t0) * 1000),
        "results": _format_hits(res.points),
    }


def fetch_kb_rules_for_ids(rule_ids: List[str]) -> List[Dict[str, Any]]:
    """
    Context Assembly helper: fetch verified kb_rule points from Qdrant by exact rule_id filter
    (uses payload index, zero embedding cost).
    """
    unique_ids = list(dict.fromkeys(rid for rid in rule_ids if rid))
    if not unique_ids:
        return []

    qdrant = get_qdrant_client()
    records, _ = qdrant.scroll(
        collection_name=settings.QDRANT_COLLECTION,
        scroll_filter=models.Filter(
            must=[
                models.FieldCondition(key="source_type", match=models.MatchValue(value="kb_rule")),
                models.FieldCondition(key="rule_id", match=models.MatchAny(any=unique_ids)),
            ]
        ),
        limit=len(unique_ids),
        with_payload=True,
        with_vectors=False,
    )

    by_rule: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        p = rec.payload or {}
        rid = p.get("rule_id")
        if rid:
            by_rule[rid] = {
                "rule_id": rid,
                "provider": p.get("provider"),
                "action_id": p.get("action_id"),
                "option": p.get("option"),
                "baseline_value": p.get("baseline_value"),
                "downtime": p.get("downtime"),
                "reboot_required": p.get("reboot_required"),
                "powercli_remediation": p.get("powercli_remediation"),
                "cli_command": p.get("cli_command") or p.get("powercli_remediation"),
                "rollback_command": p.get("rollback_command", ""),
                "text": p.get("text", ""),
            }

    return [by_rule[rid] for rid in unique_ids if rid in by_rule]


def retrieve_with_context(
    query: str,
    limit: int = 5,
    prefetch_limit: int = 20,
    query_filter: Optional[models.Filter] = None,
) -> Dict[str, Any]:
    """
    Full Step 3 Retrieval + Context Assembly:
    1) Run Hybrid RRF search (with Redis DB 1 embedding cache)
    2) Auto-attach verified kb_rule fixes for any matched findings/standards
    """
    search_res = search_hybrid_rrf(
        query=query,
        limit=limit,
        prefetch_limit=prefetch_limit,
        query_filter=query_filter,
    )
    results = search_res["results"]

    already_present_kb = {
        h["rule_id"] for h in results if h.get("source_type") == "kb_rule" and h.get("rule_id")
    }
    needed_rule_ids = [
        h["rule_id"]
        for h in results
        if h.get("rule_id") and h["rule_id"] not in already_present_kb
    ]

    t_enrich = time.perf_counter()
    attached_kb = fetch_kb_rules_for_ids(needed_rule_ids)
    enrich_ms = int((time.perf_counter() - t_enrich) * 1000)

    return {
        **search_res,
        "enrich_ms": enrich_ms,
        "total_ms": search_res["total_ms"] + enrich_ms,
        "attached_kb_rules": attached_kb,
    }


def compare_search_modes(
    query: str,
    limit: int = 5,
    query_filter: Optional[models.Filter] = None,
) -> Dict[str, Any]:
    """Compare dense-only, sparse-only, and hybrid RRF side by side on the same query."""
    dense_res = search_dense(query, limit=limit, query_filter=query_filter)
    sparse_res = search_sparse(query, limit=limit, query_filter=query_filter)
    hybrid_res = search_hybrid_rrf(query, limit=limit, query_filter=query_filter)
    return {
        "query": query,
        "dense": dense_res,
        "sparse": sparse_res,
        "hybrid_rrf": hybrid_res,
    }
