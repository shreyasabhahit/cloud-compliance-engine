from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, joinedload

from app.db.session import get_db
from app.auth.dependencies import get_current_user
from app.db.models import User, ComplianceRemediation, KBEntry, ApiIntegration, ComplianceScan
from app.db.schemas import (
    RemediationProposalRequest,
    RemediationChatRequest,
    RemediationResponseSchema,
    RemediationHistoryResponseSchema,
)
from app.services.remediation_agent import (
    generate_remediation_plan,
    chat_with_remediation_advisor,
    stream_chat_with_remediation_advisor,
)
from app.services.remediation_executor import execute_remediation, execute_remediation_rollback

router = APIRouter(prefix="/api/v1/remediations", tags=["Remediations & AI Advisor"])


def _serialize_remediation(rec: ComplianceRemediation) -> Dict[str, Any]:
    return {
        "id": rec.id,
        "scan_id": rec.scan_id,
        "integration_id": rec.integration_id,
        "control_id": rec.control_id,
        "resource_id": rec.resource_id,
        "resource_name": rec.resource_name,
        "resource_type": rec.resource_type,
        "provider": rec.provider,
        "integration_name": rec.integration.name if rec.integration else None,
        "scan_name": rec.scan.display_name if rec.scan else None,
        "status": rec.status,
        "plan": rec.plan or {},
        "execution_log": rec.execution_log,
        "applied_by": rec.applied_by,
        "applied_at": rec.applied_at,
        "verified_at": rec.verified_at,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
    }


@router.get("", response_model=RemediationHistoryResponseSchema)
@router.get("/", response_model=RemediationHistoryResponseSchema)
def list_remediation_history(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by remediation status"),
    provider: Optional[str] = Query(None, description="Filter by provider"),
    search: Optional[str] = Query(None, description="Search by control_id, resource, or actor"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    List remediation audit history across integrations scoped by RBAC,
    including status counts and friendly integration/scan display names.
    """
    base_query = db.query(ComplianceRemediation).join(
        ApiIntegration,
        ComplianceRemediation.integration_id == ApiIntegration.integration_id,
    )
    if current_user.role != "superadmin":
        base_query = base_query.filter(ApiIntegration.user_id == current_user.user_id)

    if provider and provider.strip().lower() != "all":
        base_query = base_query.filter(ComplianceRemediation.provider == provider.strip().lower())

    status_rows = (
        base_query.with_entities(ComplianceRemediation.status, func.count(ComplianceRemediation.id))
        .group_by(ComplianceRemediation.status)
        .all()
    )
    status_counts = {st: cnt for st, cnt in status_rows if st}

    filtered_query = base_query
    if status_filter and status_filter.strip().upper() != "ALL":
        statuses = [s.strip().upper() for s in status_filter.split(",") if s.strip()]
        if statuses:
            filtered_query = filtered_query.filter(
                ComplianceRemediation.status.in_(statuses)
            )

    if search and search.strip():
        term = f"%{search.strip()}%"
        filtered_query = filtered_query.filter(
            or_(
                ComplianceRemediation.control_id.ilike(term),
                ComplianceRemediation.resource_name.ilike(term),
                ComplianceRemediation.resource_id.ilike(term),
                ComplianceRemediation.applied_by.ilike(term),
                ApiIntegration.name.ilike(term),
            )
        )

    filtered_total = filtered_query.count()
    records = (
        filtered_query.options(
            joinedload(ComplianceRemediation.integration),
            joinedload(ComplianceRemediation.scan),
        )
        .order_by(func.coalesce(ComplianceRemediation.updated_at, ComplianceRemediation.created_at).desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "total": filtered_total,
        "status_counts": status_counts,
        "items": [_serialize_remediation(r) for r in records],
    }


@router.post("/suggest", response_model=RemediationResponseSchema, status_code=status.HTTP_201_CREATED)
async def suggest_remediation(
    req: RemediationProposalRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Generates an AI-synthesized remediation plan grounded in the verified Knowledge Base entry.
    Saves the plan in the database with status PROPOSED for admin review.
    """
    # 1. Verify and Auto-Resolve Integration ID
    integration = None
    if req.integration_id and req.integration_id > 0:
        integration = db.query(ApiIntegration).filter(
            ApiIntegration.integration_id == req.integration_id,
        ).first()

    # If integration not found directly, resolve from scan_id
    if not integration and req.scan_id:
        scan_obj = db.query(ComplianceScan).filter(ComplianceScan.id == req.scan_id).first()
        if scan_obj and scan_obj.integration_id:
            integration = db.query(ApiIntegration).filter(
                ApiIntegration.integration_id == scan_obj.integration_id,
            ).first()
            if integration:
                req.integration_id = integration.integration_id

    # If still not found, fallback to active integration for requested provider
    if not integration:
        prov_low = (req.provider or "vmware").strip().lower()
        prov_filter = ["vmware", "vsphere"] if prov_low in ("vmware", "vsphere") else [prov_low]
        integration = db.query(ApiIntegration).filter(
            ApiIntegration.provider_name.in_(prov_filter),
        ).first()
        if integration:
            req.integration_id = integration.integration_id

    if not integration:
        raise HTTPException(
            status_code=404,
            detail=f"Integration '{req.integration_id}' not found. Please select an active cloud integration."
        )

    # 2. Retrieve verified KB entry
    prov_norm = (req.provider or integration.provider_name or "vmware").strip().lower()
    kb_entry = db.query(KBEntry).filter(
        KBEntry.control_id == req.control_id,
        KBEntry.provider == prov_norm,
    ).first()

    # 3. Assemble finding telemetry
    default_rtype = "OpenStack::Resource" if prov_norm == "openstack" else "VirtualMachine"
    if kb_entry and kb_entry.execution:
        mode_str = "guided" if kb_entry.execution.get("action_id") == "manual_guidance" else "automated"
    else:
        from app.routers.compliance import is_guided_remediation
        mode_str = req.remediation_mode or ("guided" if is_guided_remediation(req.control_id, provider_name=prov_norm) else "automated")

    finding_data = {
        "rule_id": req.control_id,
        "provider_name": prov_norm,
        "resource_name": req.resource_name or req.resource_id,
        "resource_id": req.resource_id,
        "resource_type": req.resource_type or default_rtype,
        "observed_value": req.observed_value or "Non-compliant",
        "expected_value": req.expected_value or (kb_entry.execution.get("params", {}).get("value") if kb_entry else "Compliant baseline"),
        "title": req.title or req.control_id,
        "description": req.description or "",
        "remediation_mode": mode_str,
    }

    # 4. Generate plan via AI Agent (with deterministic fallback)
    plan = await generate_remediation_plan(finding_data, kb_entry)

    # 5. Check if an active remediation proposal already exists
    existing = db.query(ComplianceRemediation).filter(
        ComplianceRemediation.integration_id == req.integration_id,
        ComplianceRemediation.control_id == req.control_id,
        ComplianceRemediation.resource_id == req.resource_id,
    ).first()

    if existing and existing.status in ["PROPOSED", "FAILED"]:
        existing.plan = plan
        existing.status = "PROPOSED"
        existing.resource_name = req.resource_name or existing.resource_name
        existing.scan_id = req.scan_id or existing.scan_id
        db.commit()
        db.refresh(existing)
        return existing

    # Create new remediation record
    new_remediation = ComplianceRemediation(
        scan_id=req.scan_id,
        integration_id=req.integration_id,
        control_id=req.control_id,
        resource_id=req.resource_id,
        resource_name=req.resource_name or req.resource_id,
        resource_type=req.resource_type or "VirtualMachine",
        provider=req.provider,
        status="PROPOSED",
        plan=plan,
    )
    db.add(new_remediation)
    db.commit()
    db.refresh(new_remediation)
    return new_remediation


@router.post("/chat")
async def chat_remediation(
    req: RemediationChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Handles interactive conversational Q&A about a specific finding in the Slide-Over Drawer.
    Answers sysadmin questions regarding prerequisites, operational risk, and blast radius.
    """
    kb_entry = db.query(KBEntry).filter(
        KBEntry.control_id == req.control_id,
    ).first()

    finding_data = {
        "rule_id": req.control_id,
        "resource_name": req.resource_name or req.resource_id,
        "resource_id": req.resource_id,
        "observed_value": "Non-compliant",
        "expected_value": "Compliant baseline",
    }

    reply = await chat_with_remediation_advisor(
        finding=finding_data,
        kb_entry=kb_entry,
        user_message=req.message,
        history=req.conversation_history,
    )
    return {"reply": reply}


@router.post("/chat/stream")
async def stream_chat_advisor(
    req: RemediationChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Streams interactive conversational guidance from the AI advisor using Server-Sent Events (SSE).
    Reduces Time-to-First-Token (TTFT) to ~250ms for instant real-time typing feedback.
    """
    kb_entry = db.query(KBEntry).filter(
        KBEntry.control_id == req.control_id,
    ).first()

    finding_data = {
        "rule_id": req.control_id,
        "resource_name": req.resource_name or req.resource_id,
        "resource_id": req.resource_id,
        "observed_value": "Non-compliant",
        "expected_value": "Compliant baseline",
    }

    generator = stream_chat_with_remediation_advisor(
        finding=finding_data,
        kb_entry=kb_entry,
        user_message=req.message,
        history=req.conversation_history,
    )

    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{remediation_id}/approve", response_model=RemediationResponseSchema)
def approve_and_apply_remediation(
    remediation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Executes the approved remediation on the live vCenter infrastructure,
    runs a Closed-Loop Verification check, and updates the status to VERIFIED or FAILED.
    """
    remediation = db.query(ComplianceRemediation).filter(
        ComplianceRemediation.id == remediation_id
    ).first()
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found.")

    if remediation.plan and (remediation.plan.get("remediation_mode") == "guided" or remediation.plan.get("is_automated") is False):
        platform_label = "OpenStack" if (remediation.provider or "").lower() == "openstack" else "vSphere"
        raise HTTPException(
            status_code=400,
            detail=f"This control requires guided manual configuration. Automated 1-click execution is disabled. Please perform the manual steps in {platform_label} and trigger a new Compliance Scan to verify compliance."
        )

    success, msg, details = execute_remediation(
        db=db,
        remediation_id=remediation_id,
        applied_by=current_user.user_email,
    )

    db.refresh(remediation)
    return remediation


@router.post("/{remediation_id}/rollback", response_model=RemediationResponseSchema)
def rollback_remediation(
    remediation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Executes the stored rollback procedure to safely revert the resource back
    to its state prior to remediation.
    """
    remediation = db.query(ComplianceRemediation).filter(
        ComplianceRemediation.id == remediation_id
    ).first()
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found.")

    if remediation.plan and (remediation.plan.get("remediation_mode") == "guided" or remediation.plan.get("is_automated") is False):
        platform_label = "OpenStack" if (remediation.provider or "").lower() == "openstack" else "vSphere"
        raise HTTPException(
            status_code=400,
            detail=f"This control requires guided manual configuration. Automated 1-click execution is disabled. Please perform the manual steps in {platform_label} and trigger a new Compliance Scan to verify compliance."
        )

    success, msg, details = execute_remediation_rollback(
        db=db,
        remediation_id=remediation_id,
        applied_by=current_user.user_email,
    )

    if not success:
        raise HTTPException(status_code=500, detail=f"Rollback failed: {msg}")

    db.refresh(remediation)
    return remediation


@router.get("/status/{integration_id}/{control_id}/{resource_id}", response_model=Optional[RemediationResponseSchema])
def get_remediation_status(
    integration_id: int,
    control_id: str,
    resource_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Fetches the latest remediation record for a specific finding if one exists.
    """
    query = db.query(ComplianceRemediation).filter(
        ComplianceRemediation.control_id == control_id,
        ComplianceRemediation.resource_id == resource_id,
    )
    if integration_id and integration_id > 1:
        query = query.filter(ComplianceRemediation.integration_id == integration_id)

    record = query.order_by(ComplianceRemediation.created_at.desc()).first()
    return record
