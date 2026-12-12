import os
import sys
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session
from app.config import settings

_is_worker = (
    os.getenv("COMPLIANCE_WORKER_PROCESS") == "1"
    or "celery" in sys.argv[0].lower()
)
_pool_size = settings.WORKER_DB_POOL_SIZE if _is_worker else settings.DB_POOL_SIZE
_max_overflow = settings.WORKER_DB_MAX_OVERFLOW if _is_worker else settings.DB_MAX_OVERFLOW

# Engine connecting to PostgreSQL "Compliance Scan"
engine = create_engine(
    settings.get_database_url(),
    future=True,
    pool_size=_pool_size,
    max_overflow=_max_overflow,
    pool_timeout=30,
    pool_pre_ping=True,
)

class Base(DeclarativeBase):
    pass

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, class_=Session)

def get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

