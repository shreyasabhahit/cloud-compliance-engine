from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.db.models import ApiIntegration, ComplianceScan, User, CloudProvider
from app.db.schemas import (
    APIIntegrationCreate, APIIntegrationUpdate, APIIntegrationResponse,
    CloudConnectionTestResult, ConfigureSchedulePayload
)
from app.auth.security import encrypt
from app.auth.dependencies import get_current_active_user
from app.services.cloud_manager import (
    PROVIDER_FIELDS_METADATA,
    test_cloud_integration_connection,
    get_sensitive_field_names_from_db,
)
from app.services.schedule_utils import calculate_next_scan_at

api_router = APIRouter(prefix="/api/v1/integrations", tags=["Cloud Integrations"])
router = api_router  # Alias for backward-compatible imports

SENSITIVE_KEYS = [
    'password', 'token', 'aws_secret_access_key', 'secret_access_key',
    'secret_key', 'api_key', 'AI_API_KEY', 'vcenter_password'
]


def _process_credentials(extra_fields: Dict[str, Any], db: Optional[Session] = None) -> tuple[Dict[str, Any], Dict[str, Any]]:
    auth_data = {}
    auth_encrypt = {}

    sensitive_keys = set(SENSITIVE_KEYS)
    if db:
        sensitive_keys.update(get_sensitive_field_names_from_db(db))

    for key, value in extra_fields.items():
        key_lower = key.lower()
        if (
            key in sensitive_keys
            or key_lower in sensitive_keys
            or any(sub in key_lower for sub in ['password', 'secret', 'token', 'private_key', 'api_key'])
        ):
            auth_encrypt[key] = encrypt(str(value))
        else:
            auth_data[key] = value
    return auth_data, auth_encrypt


def _extract_all_credentials(
    payload: APIIntegrationCreate | APIIntegrationUpdate,
    provider_name: Optional[str] = None,
) -> Dict[str, Any]:
    creds = dict(payload.extra_fields or {})
    pname = (provider_name or getattr(payload, "provider_name", None) or "").lower()

    # Direct VMware & Provider attributes
    if getattr(payload, "vcenter_url", None):
        if pname in ("vmware", "vsphere", ""):
            creds["vcenter_url"] = payload.vcenter_url
            creds.setdefault("url", payload.vcenter_url)
    if getattr(payload, "username", None):
        creds["username"] = payload.username
    if getattr(payload, "password", None):
        creds["password"] = payload.password

    # Include any dynamic top-level properties passed by the caller
    if hasattr(payload, "model_extra") and payload.model_extra:
        for k, v in payload.model_extra.items():
            if k not in ["name", "provider_name", "scan_schedule", "is_schedule_enabled"] and k not in creds:
                creds[k] = v

    # Normalize url aliases only for VMware/vSphere providers
    if pname in ("vmware", "vsphere", ""):
        if "url" in creds and "vcenter_url" not in creds:
            creds["vcenter_url"] = creds["url"]
        elif "vcenter_url" in creds and "url" not in creds:
            creds["url"] = creds["vcenter_url"]

    return creds



def _build_integration_response(integration: ApiIntegration, db: Session) -> APIIntegrationResponse:
    """
    Enriches integration model with:
    - Connection status & last_checked_at
    - Added when (created_at & added_at alias)
    - Last scan details (last_scanned_at, last_scan_status, last_scan_score, last_scan_id)
    - Scheduled scan details (is_schedule_enabled, scan_schedule, next_scan_at)
    """
    latest_scan = db.query(ComplianceScan).filter(
        ComplianceScan.integration_id == integration.integration_id
    ).order_by(ComplianceScan.created_at.desc()).first()

    last_scanned_at = integration.last_scanned_at
    last_scan_status = "NEVER_SCANNED"
    last_scan_score = None
    last_scan_id = None

    if latest_scan:
        last_scanned_at = latest_scan.completed_at or latest_scan.created_at or integration.last_scanned_at
        last_scan_status = latest_scan.status
        last_scan_score = latest_scan.overall_compliance_score
        last_scan_id = latest_scan.id

    return APIIntegrationResponse(
        integration_id=integration.integration_id,
        name=integration.name,
        provider_name=integration.provider_name,
        user_id=integration.user_id,
        connection_status=integration.connection_status or "pending",
        last_checked_at=integration.last_checked_at,
        sync_status=integration.sync_status,
        last_synced_at=integration.last_synced_at,
        sync_error=integration.sync_error,
        created_at=integration.created_at,
        added_at=integration.created_at,
        updated_at=integration.updated_at,
        last_scanned_at=last_scanned_at,
        last_scan_status=last_scan_status,
        last_scan_score=last_scan_score,
        last_scan_id=last_scan_id,
        scan_schedule=integration.scan_schedule,
        is_schedule_enabled=integration.is_schedule_enabled or False,
        next_scan_at=integration.next_scan_at,
        auth_data=integration.auth_data,
    )


# ==========================================
# USER-SPECIFIC CLOUD INTEGRATION ROUTES
# ==========================================

@api_router.get("/providers")
def get_providers_metadata(
    format: str = Query("dict", description="'dict' for {provider: fields}, 'list' for detailed provider objects"),
    db: Session = Depends(get_db),
):
    """
    List supported cloud providers and their required credential fields dynamically from the database.
    Edit the cloud_providers database table or call /api/v1/providers to update fields without editing Python code.
    """
    providers = db.query(CloudProvider).filter(CloudProvider.is_active == True).order_by(CloudProvider.id.asc()).all()
    if format == "list":
        return [
            {
                "id": p.id,
                "provider_name": p.provider_name,
                "display_name": p.display_name,
                "description": p.description,
                "icon": p.icon,
                "fields": p.fields or [],
            }
            for p in providers
        ]
    if providers:
        return {p.provider_name: (p.fields or []) for p in providers}
    return PROVIDER_FIELDS_METADATA


@api_router.post("", response_model=APIIntegrationResponse, status_code=status.HTTP_201_CREATED)
@api_router.post("/", response_model=APIIntegrationResponse, status_code=status.HTTP_201_CREATED)
def create_integration(
    payload: APIIntegrationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Register a new cloud provider integration (OpenStack, VMware, AWS) for the current user."""
    all_creds = _extract_all_credentials(payload, provider_name=payload.provider_name)
    auth_data, auth_encrypt = _process_credentials(all_creds, db=db)

    is_sched = bool(
        payload.is_schedule_enabled
        and payload.scan_schedule
        and payload.scan_schedule.lower().strip() not in {"manual", "none", "disabled"}
    )
    next_scan = calculate_next_scan_at(payload.scan_schedule, is_sched)

    new_integration = ApiIntegration(
        name=payload.name,
        provider_name=payload.provider_name.lower(),
        is_change=True,
        user_id=current_user.user_id,
        auth_data=auth_data,
        auth_encrypt=auth_encrypt,
        connection_status="pending",
        scan_schedule=payload.scan_schedule,
        is_schedule_enabled=is_sched,
        next_scan_at=next_scan,
    )
    db.add(new_integration)
    db.commit()
    db.refresh(new_integration)

    # Test initial connection
    connected, msg = test_cloud_integration_connection(new_integration)
    new_integration.connection_status = "success" if connected else "failed"
    new_integration.last_checked_at = datetime.now(timezone.utc)
    new_integration.sync_error = None if connected else msg
    db.commit()
    db.refresh(new_integration)

    return _build_integration_response(new_integration, db)


@api_router.get("", response_model=List[APIIntegrationResponse])
@api_router.get("/", response_model=List[APIIntegrationResponse])
def list_integrations(
    provider_name: Optional[str] = Query(None, description="Optional provider filter"),
    all_users: bool = Query(False, description="Superadmin only: list integrations for all users"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """List registered cloud integrations belonging to current user with scan history, schedules, and connection statuses."""
    query = db.query(ApiIntegration)
    if current_user.role != "superadmin" or not all_users:
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    if provider_name:
        query = query.filter(ApiIntegration.provider_name == provider_name.lower())

    integrations = query.order_by(ApiIntegration.created_at.desc()).all()
    return [_build_integration_response(integ, db) for integ in integrations]


@api_router.get("/{integration_id}", response_model=APIIntegrationResponse)
def get_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Get single cloud integration details with latest scan, schedule, and connection status."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    return _build_integration_response(integration, db)


@api_router.put("/{integration_id}", response_model=APIIntegrationResponse)
def update_integration(
    integration_id: int,
    payload: APIIntegrationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Update cloud integration credentials, schedule, or name."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    if payload.name:
        integration.name = payload.name

    if payload.scan_schedule is not None or payload.is_schedule_enabled is not None:
        if payload.scan_schedule is not None:
            integration.scan_schedule = payload.scan_schedule
        if payload.is_schedule_enabled is not None:
            integration.is_schedule_enabled = payload.is_schedule_enabled
        if (integration.scan_schedule or "").lower().strip() in {"manual", "none", "disabled"}:
            integration.is_schedule_enabled = False
        integration.next_scan_at = calculate_next_scan_at(integration.scan_schedule, integration.is_schedule_enabled)

    all_creds = _extract_all_credentials(payload, provider_name=integration.provider_name)
    if all_creds:
        auth_data, auth_encrypt = _process_credentials(all_creds, db=db)
        current_auth_data = dict(integration.auth_data or {})
        current_auth_data.update(auth_data)
        current_auth_encrypt = dict(integration.auth_encrypt or {})
        current_auth_encrypt.update(auth_encrypt)

        integration.auth_data = current_auth_data
        integration.auth_encrypt = current_auth_encrypt

    db.commit()
    db.refresh(integration)
    return _build_integration_response(integration, db)


@api_router.post("/{integration_id}/schedule", response_model=APIIntegrationResponse)
def configure_integration_schedule(
    integration_id: int,
    payload: ConfigureSchedulePayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Configure or update an automated scan schedule for a cloud integration."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    is_sched = bool(
        payload.is_schedule_enabled
        and payload.scan_schedule
        and payload.scan_schedule.lower().strip() not in {"manual", "none", "disabled"}
    )
    integration.scan_schedule = payload.scan_schedule
    integration.is_schedule_enabled = is_sched
    integration.next_scan_at = calculate_next_scan_at(payload.scan_schedule, is_sched)

    db.commit()
    db.refresh(integration)
    return _build_integration_response(integration, db)


@api_router.delete("/{integration_id}/schedule", response_model=APIIntegrationResponse)
def disable_integration_schedule(
    integration_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Disable the automated scan schedule for an integration."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    integration.is_schedule_enabled = False
    integration.next_scan_at = None

    db.commit()
    db.refresh(integration)
    return _build_integration_response(integration, db)


@api_router.delete("/{integration_id}")
def delete_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Delete a cloud integration and associated scans/reports."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    db.delete(integration)
    db.commit()
    return {"status": "success", "message": f"Integration {integration_id} deleted successfully."}


@api_router.post("/{integration_id}/test", response_model=CloudConnectionTestResult)
def test_integration(
    integration_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Test live connectivity against the cloud provider using decrypted credentials."""
    query = db.query(ApiIntegration).filter(ApiIntegration.integration_id == integration_id)
    if current_user.role != "superadmin":
        query = query.filter(ApiIntegration.user_id == current_user.user_id)
    integration = query.first()
    if not integration:
        raise HTTPException(status_code=404, detail="Integration not found")

    connected, message = test_cloud_integration_connection(integration)
    integration.connection_status = "success" if connected else "failed"
    integration.last_checked_at = datetime.now(timezone.utc)
    integration.sync_error = None if connected else message
    db.commit()

    return CloudConnectionTestResult(
        integration_id=integration.integration_id,
        integration_name=integration.name,
        provider_name=integration.provider_name,
        connected=connected,
        message=message,
    )
