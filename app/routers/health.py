from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.config import settings

router = APIRouter(tags=["Health & Status"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    """Health check endpoint checking database connectivity and runtime status."""
    db_status = "healthy"
    current_db = "unknown"
    try:
        current_db = db.execute(text("SELECT current_database();")).scalar()
    except Exception as e:
        db_status = f"unhealthy: {e}"

    return {
        "status": "online" if db_status == "healthy" else "degraded",
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database": {
            "status": db_status,
            "connected_database": current_db,
        },
        "supported_cloud_providers": ["openstack", "vsphere", "vmware", "aws"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

