from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.db.models import CloudProvider, User
from app.db.schemas import CloudProviderCreate, CloudProviderUpdate, CloudProviderResponse
from app.auth.dependencies import get_current_active_user, get_current_admin_user

router = APIRouter(prefix="/api/v1/providers", tags=["Cloud Providers Metadata"])


@router.get("", response_model=List[CloudProviderResponse])
def list_cloud_providers(
    include_inactive: bool = Query(False, description="Whether to include inactive providers"),
    db: Session = Depends(get_db),
):
    """
    List all cloud provider definitions and their dynamic UI input fields stored in the database.
    Used by frontend forms to dynamically render connection fields for VMware, OpenStack, AWS, etc.
    """
    query = db.query(CloudProvider)
    if not include_inactive:
        query = query.filter(CloudProvider.is_active == True)
    return query.order_by(CloudProvider.id.asc()).all()


@router.get("/{provider_name}", response_model=CloudProviderResponse)
def get_cloud_provider(
    provider_name: str,
    db: Session = Depends(get_db),
):
    """
    Get dynamic field metadata for a single cloud provider by name (e.g. 'vmware', 'openstack', 'aws').
    """
    provider = db.query(CloudProvider).filter(
        CloudProvider.provider_name == provider_name.lower().strip()
    ).first()
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Cloud provider '{provider_name}' not found in database."
        )
    return provider


@router.post("", response_model=CloudProviderResponse, status_code=status.HTTP_201_CREATED)
def create_cloud_provider(
    payload: CloudProviderCreate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(get_current_admin_user),
):
    """
    Create a new cloud provider definition and its required input fields directly in the database.
    Admin privilege required.
    """
    p_name = payload.provider_name.lower().strip()
    existing = db.query(CloudProvider).filter(CloudProvider.provider_name == p_name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cloud provider '{p_name}' already exists in database."
        )

    provider = CloudProvider(
        provider_name=p_name,
        display_name=payload.display_name,
        description=payload.description,
        icon=payload.icon,
        is_active=payload.is_active,
        fields=payload.fields,
    )
    db.add(provider)
    db.commit()
    db.refresh(provider)
    return provider


@router.put("/{provider_name}", response_model=CloudProviderResponse)
def update_cloud_provider(
    provider_name: str,
    payload: CloudProviderUpdate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(get_current_admin_user),
):
    """
    Update cloud provider fields, labels, placeholders, or descriptions directly in the database.
    Allows instant adjustments without modifying backend code or restarting services.
    Admin privilege required.
    """
    p_name = provider_name.lower().strip()
    provider = db.query(CloudProvider).filter(CloudProvider.provider_name == p_name).first()
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Cloud provider '{provider_name}' not found."
        )

    if payload.display_name is not None:
        provider.display_name = payload.display_name
    if payload.description is not None:
        provider.description = payload.description
    if payload.icon is not None:
        provider.icon = payload.icon
    if payload.is_active is not None:
        provider.is_active = payload.is_active
    if payload.fields is not None:
        provider.fields = payload.fields

    db.commit()
    db.refresh(provider)
    return provider


@router.delete("/{provider_name}", status_code=status.HTTP_200_OK)
def deactivate_cloud_provider(
    provider_name: str,
    hard_delete: bool = Query(False, description="If true, permanently deletes record; otherwise deactivates it"),
    db: Session = Depends(get_db),
    admin_user: User = Depends(get_current_admin_user),
):
    """
    Deactivate or permanently remove a cloud provider from the database.
    Admin privilege required.
    """
    p_name = provider_name.lower().strip()
    provider = db.query(CloudProvider).filter(CloudProvider.provider_name == p_name).first()
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Cloud provider '{provider_name}' not found."
        )

    if hard_delete:
        db.delete(provider)
        db.commit()
        return {"status": "success", "message": f"Provider '{p_name}' permanently deleted from database."}
    else:
        provider.is_active = False
        db.commit()
        return {"status": "success", "message": f"Provider '{p_name}' deactivated in database."}

