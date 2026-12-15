import os
import urllib.parse
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings
from sqlalchemy.engine import URL

BASE_DIR = Path(__file__).resolve().parent.parent

class Settings(BaseSettings):
    APP_NAME: str = "Compliance Engine"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Server configuration
    HOST: str = "0.0.0.0"
    PORT: int = 9995
    
    # PostgreSQL Configuration
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: str = "postgres"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "Compliance Scan"
    DATABASE_URL: str = ""
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 10
    WORKER_DB_POOL_SIZE: int = 4
    WORKER_DB_MAX_OVERFLOW: int = 4

    # Redis & Celery Configuration
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str = ""
    REDIS_BROKER_DB: int = 0
    REDIS_CACHE_DB: int = 1
    CELERY_BROKER_URL: str = ""
    REDIS_CACHE_URL: str = ""
    CELERY_ENABLED: bool = True
    SCAN_ORPHAN_TIMEOUT_MINUTES: int = 20
    
    # Security / JWT
    SECRET_KEY: str = "4e3fe37e62cad21a80d34159ebd104f53451ab41c6f284ce49f2cb74f58044b6"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days
    
    # CORS
    CORS_ORIGINS: List[str] = ["*"]
    
    # Paths
    CONFIG_DIR: str = str(BASE_DIR / "config")
    KNOWLEDGE_BASE_DIR: str = str(BASE_DIR / "knowledge_base")

    # LLM Inference Configuration (Model-Agnostic, OpenAI-compatible)
    # LLM_BASE_URL: str = "http://10.12.3.165:8000/v1"
    LLM_BASE_URL: str = "http://10.12.3.163:11434/v1"
    # LLM_MODEL_NAME: str = "Qwen/Qwen3.8-27B"
    LLM_MODEL_NAME: str = "qwen3.8:27b-q8_0"       
    LLM_API_KEY: str = "EMPTY"
    LLM_TIMEOUT_SECONDS: float = 90.0
    LLM_REASONING_EFFORT: Optional[str] = "none"

    # Qdrant Vector DB & Embedding Configuration (Production RAG)
    QDRANT_HOST: str = "localhost"
    QDRANT_PORT: int = 6333
    QDRANT_GRPC_PORT: int = 6334
    QDRANT_PREFER_GRPC: bool = False
    QDRANT_COLLECTION: str = "compliance_knowledge"
    EMBEDDING_MODEL_NAME: str = "qwen3-embedding:4b"
    EMBEDDING_DIM: int = 2560

    # AI Chat Memory Configuration (Redis DB 1 + PostgreSQL + Celery)
    CHAT_WINDOW_MESSAGES: int = 16
    CHAT_SUMMARY_TRIGGER: int = 6
    CHAT_HISTORY_MSG_CHAR_LIMIT: int = 1500
    CHAT_SESSION_CACHE_TTL_SECONDS: int = 86400  # 24 hours

    # Langfuse Observability (Self-Hosted or Cloud; fail-open when disabled)
    LANGFUSE_ENABLED: bool = False
    LANGFUSE_PUBLIC_KEY: str = ""
    LANGFUSE_SECRET_KEY: str = ""
    LANGFUSE_HOST: str = "http://localhost:3001"
    LANGFUSE_ENVIRONMENT: str = "development"
    
    class Config:
        env_file = str(BASE_DIR / ".env")
        env_file_encoding = "utf-8"
        extra = "allow"

    def get_database_url(self) -> URL | str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        return URL.create(
            drivername="postgresql+psycopg2",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            database=self.POSTGRES_DB,
        )

    def _build_redis_url(self, db: int) -> str:
        auth_part = ""
        if self.REDIS_PASSWORD:
            encoded_pw = urllib.parse.quote(self.REDIS_PASSWORD, safe="")
            auth_part = f":{encoded_pw}@"
        return f"redis://{auth_part}{self.REDIS_HOST}:{self.REDIS_PORT}/{db}"

    def get_celery_broker_url(self) -> str:
        if self.CELERY_BROKER_URL:
            return self.CELERY_BROKER_URL
        return self._build_redis_url(self.REDIS_BROKER_DB)

    def get_redis_cache_url(self) -> str:
        if self.REDIS_CACHE_URL:
            return self.REDIS_CACHE_URL
        return self._build_redis_url(self.REDIS_CACHE_DB)

    def get_ollama_base_url(self) -> str:
        base = self.LLM_BASE_URL.rstrip("/")
        if base.endswith("/v1"):
            return base[:-3]
        return base

settings = Settings()

