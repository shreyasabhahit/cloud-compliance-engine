from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi

from app.config import settings
from app.db.init_db import init_db
from app.auth.router import router as auth_router
from app.routers.compliance import api_router as compliance_api_router
from app.routers.integrations import api_router as integrations_api_router
from app.routers.providers import router as providers_router
from app.routers.health import router as health_router
from app.routers.remediations import router as remediations_router
from app.routers.ai_assistant import router as ai_assistant_router
from app.services.observability import shutdown_observability


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    print(f"[STARTUP] Starting up {settings.APP_NAME} v{settings.APP_VERSION}...")
    try:
        init_db()
        print("[STARTUP] Database initialized, standards verified, and orphaned scans recovered.")
    except Exception as e:
        print(f"[STARTUP ERROR] Database initialization encountered an error: {e}")
    yield
    shutdown_observability()
    print(f"[SHUTDOWN] Shutting down {settings.APP_NAME}...")


app = FastAPI(
    title="Compliance Engine API",
    description="""
## Compliance Engine & Multi-Cloud Security Audit Platform

A dedicated microservice for automated compliance auditing and continuous security posture management across OpenStack, VMware vSphere, and AWS environments.

### Core Capabilities:
* **JWT Authentication**: Secure Bearer Token authorization with role-based access control.
* **Cloud API Integrations**: Encrypted credential storage and live connection testing for OpenStack Keystone, VMware vSphere SDK (pyVmomi), and AWS STS.
* **Unified Compliance Scanner**: Live scanning with 19+ frameworks (CIS Controls 8.1, NIST SP 800-53, PCI-DSS, ISO 27001, VMware SCG 8.0, CIS AWS Foundations 3.0).
* **Mute / Suppression Rules**: Granular resource and control-level suppression with audit trails.
* **Dashboard Analytics**: Executive Threat Score calculation, check finding diffs, severity breakdowns, and resource inventory.
    """,
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Routers
app.include_router(health_router)
app.include_router(auth_router)
app.include_router(providers_router)
app.include_router(compliance_api_router)
app.include_router(integrations_api_router)
app.include_router(remediations_router)
app.include_router(ai_assistant_router)


@app.get("/", tags=["Root"])
def root_endpoint():
    return {
        "app_name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "online",
        "documentation": "/docs",
        "health": "/health"
    }


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    openapi_schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    # Define Bearer Token security scheme
    openapi_schema["components"]["securitySchemes"] = {
        "OAuth2PasswordBearer": {
            "type": "oauth2",
            "flows": {
                "password": {
                    "tokenUrl": "/auth/token",
                    "scopes": {}
                }
            }
        }
    }
    app.openapi_schema = openapi_schema
    return app.openapi_schema

app.openapi = custom_openapi
