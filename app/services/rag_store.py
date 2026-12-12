from typing import Any, Dict, Optional

from qdrant_client import QdrantClient, models

from app.config import settings

PAYLOAD_INDEX_FIELDS: Dict[str, models.PayloadSchemaType] = {
    "source_type": models.PayloadSchemaType.KEYWORD,
    "provider": models.PayloadSchemaType.KEYWORD,
    "status": models.PayloadSchemaType.KEYWORD,
    "severity": models.PayloadSchemaType.KEYWORD,
    "rule_id": models.PayloadSchemaType.KEYWORD,
    "resource_name": models.PayloadSchemaType.KEYWORD,
    "resource_type": models.PayloadSchemaType.KEYWORD,
    "scan_id": models.PayloadSchemaType.INTEGER,
    "integration_id": models.PayloadSchemaType.INTEGER,
    "user_id": models.PayloadSchemaType.INTEGER,
}


def get_qdrant_client() -> QdrantClient:
    """Create a QdrantClient pointing at the configured self-hosted Qdrant server."""
    return QdrantClient(
        host=settings.QDRANT_HOST,
        port=settings.QDRANT_PORT,
        grpc_port=settings.QDRANT_GRPC_PORT,
        prefer_grpc=settings.QDRANT_PREFER_GRPC,
        timeout=15.0,
    )


def ensure_compliance_collection(client: Optional[QdrantClient] = None) -> Dict[str, Any]:
    """Create the hybrid, int8-quantized compliance_knowledge collection and payload indexes if missing."""
    qdrant = client or get_qdrant_client()
    collection_name = settings.QDRANT_COLLECTION
    created = False

    if not qdrant.collection_exists(collection_name):
        qdrant.create_collection(
            collection_name=collection_name,
            vectors_config={
                "dense": models.VectorParams(
                    size=settings.EMBEDDING_DIM,
                    distance=models.Distance.COSINE,
                    on_disk=True,
                )
            },
            sparse_vectors_config={
                "sparse": models.SparseVectorParams(
                    index=models.SparseIndexParams(on_disk=False),
                    modifier=models.Modifier.IDF,
                )
            },
            quantization_config=models.ScalarQuantization(
                scalar=models.ScalarQuantizationConfig(
                    type=models.ScalarType.INT8,
                    quantile=0.99,
                    always_ram=True,
                )
            ),
        )
        created = True

    for field_name, field_schema in PAYLOAD_INDEX_FIELDS.items():
        qdrant.create_payload_index(
            collection_name=collection_name,
            field_name=field_name,
            field_schema=field_schema,
        )

    info = qdrant.get_collection(collection_name)
    return {
        "collection": collection_name,
        "created": created,
        "status": str(info.status),
        "points_count": info.points_count,
        "dense_size": info.config.params.vectors["dense"].size,
        "dense_distance": str(info.config.params.vectors["dense"].distance),
        "quantization": str(info.config.quantization_config),
        "sparse_vectors": list((info.config.params.sparse_vectors or {}).keys()),
        "payload_indexes": sorted((info.payload_schema or {}).keys()),
    }
