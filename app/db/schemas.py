from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, EmailStr


# ==========================================
# 1. AUTH SCHEMAS
# ==========================================

class UserBase(BaseModel):
    user_email: str = Field(..., description="User email address or login identifier")
    user_name: str
    role: Optional[str] = "admin"


class UserCreate(UserBase):
    password: str = Field(..., min_length=6)


class UserLogin(BaseModel):
    user_email: str = Field(..., description="User email address")
    password: str


class UserResponse(UserBase):
    user_id: int
    is_active: bool
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Optional[UserResponse] = None


class TokenData(BaseModel):
    user_email: Optional[str] = None


# ==========================================
# 2. CLOUD PROVIDER METADATA SCHEMAS
# ==========================================

class ProviderFieldItem(BaseModel):
    name: str = Field(..., description="Field key identifier (e.g. 'vcenter_url', 'username', 'password')")
    label: str = Field(..., description="Human-readable form field label")
    type: str = Field("text", description="Field input type: 'text', 'password', 'number', 'select'")
    required: bool = Field(True, description="Whether this field is mandatory")
    placeholder: Optional[str] = Field(None, description="Placeholder text for UI inputs")
    description: Optional[str] = Field(None, description="Help text or tooltip description")


class CloudProviderBase(BaseModel):
    provider_name: str = Field(..., description="Unique provider key: 'vmware', 'vsphere', 'openstack', 'aws'")
    display_name: str = Field(..., description="Human-readable title (e.g. 'VMware vSphere')")
    description: Optional[str] = Field(None, description="Detailed description of what this provider audits")
    icon: Optional[str] = Field(None, description="Icon identifier or SVG key")
    is_active: bool = Field(True, description="Whether this provider is currently available")
    fields: List[Dict[str, Any]] = Field(default_factory=list, description="Array of required/optional credential field specifications")


class CloudProviderCreate(CloudProviderBase):
    pass


class CloudProviderUpdate(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    icon: Optional[str] = None
    is_active: Optional[bool] = None
    fields: Optional[List[Dict[str, Any]]] = None


class CloudProviderResponse(CloudProviderBase):
    id: int
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ==========================================
# 3. CLOUD API INTEGRATION SCHEMAS
# ==========================================

class APIIntegrationCreate(BaseModel):
    name: str = Field(..., description="Display name for this cloud integration (e.g. 'Production VMware vCenter')")
    provider_name: str = Field(..., description="Cloud provider identifier: 'vmware' (or 'vsphere', 'openstack', 'aws')")

    # Direct VMware fields (can be passed top-level or inside extra_fields)
    vcenter_url: Optional[str] = Field(None, description="vCenter Server URL or host (e.g. 'https://vcenter.corp.local' or 'vcenter.corp.local')")
    username: Optional[str] = Field(None, description="vCenter account username (e.g. 'administrator@vsphere.local')")
    password: Optional[str] = Field(None, description="vCenter account password")

    # Automated scan scheduling (optional)
    scan_schedule: Optional[str] = Field(None, description="Automated scan recurrence: 'daily', 'weekly', 'monthly', 'hourly', cron, or None")
    is_schedule_enabled: Optional[bool] = Field(False, description="Whether automated scan schedule is active")

    # Generic extra fields dictionary (for flexible / nested payloads)
    extra_fields: Dict[str, Any] = Field(default_factory=dict, description="Credentials and connection params like vcenter_url, username, password, auth_url, etc.")

    class Config:
        extra = "allow"


class APIIntegrationUpdate(BaseModel):
    name: Optional[str] = None
    vcenter_url: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    scan_schedule: Optional[str] = None
    is_schedule_enabled: Optional[bool] = None
    extra_fields: Optional[Dict[str, Any]] = None

    class Config:
        extra = "allow"


class ConfigureSchedulePayload(BaseModel):
    scan_schedule: str = Field(..., description="Automated scan recurrence: 'daily', 'weekly', 'monthly', 'hourly', or cron expression")
    is_schedule_enabled: bool = Field(True, description="Enable or disable automated scheduled scans")


class APIIntegrationResponse(BaseModel):
    integration_id: int
    name: str
    provider_name: str
    user_id: Optional[int] = None

    # Connection Status
    connection_status: Optional[str] = "pending"  # "success", "failed", "pending"
    last_checked_at: Optional[datetime] = None
    sync_status: Optional[str] = None
    last_synced_at: Optional[datetime] = None
    sync_error: Optional[str] = None

    # Added When?
    created_at: Optional[datetime] = None
    added_at: Optional[datetime] = None  # Friendly alias for created_at
    updated_at: Optional[datetime] = None

    # Last Scan
    last_scanned_at: Optional[datetime] = None
    last_scan_status: Optional[str] = None       # "COMPLETED", "FAILED", "RUNNING", "NEVER_SCANNED"
    last_scan_score: Optional[float] = None      # e.g. 87.5
    last_scan_id: Optional[int] = None

    # Scan Scheduled Any?
    scan_schedule: Optional[str] = None          # "daily", "weekly", etc.
    is_schedule_enabled: Optional[bool] = False  # True / False
    next_scan_at: Optional[datetime] = None

    auth_data: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True



class CloudConnectionTestResult(BaseModel):
    integration_id: int
    integration_name: str
    provider_name: str
    connected: bool
    message: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ==========================================
# 3. COMPLIANCE SCAN & REPORT SCHEMAS
# ==========================================

class TriggerScanRequest(BaseModel):
    integration_id: int = Field(..., description="ID of the registered cloud integration to scan")
    scan_name: Optional[str] = Field(None, max_length=120, description="Optional friendly name for this scan run")
    framework_ids: Optional[List[str]] = Field(None, description="Optional list of framework IDs to run (e.g. ['CIS-8.1']). If omitted, evaluates all active frameworks for the provider.")


class ScanHistoryItemResponse(BaseModel):
    id: int
    scan_uuid: str
    scan_name: Optional[str] = None
    integration_id: int
    integration_name: str
    provider_name: str
    user_id: Optional[int] = None
    status: str
    overall_compliance_score: Optional[float] = 0.0
    overall_framework_score: Optional[float] = 0.0
    overall_strict_score: Optional[float] = 0.0
    total_requirements: Optional[int] = 0
    passed_requirements: Optional[int] = 0
    failed_requirements: Optional[int] = 0
    total_checks: Optional[int] = 0
    passed_checks: Optional[int] = 0
    failed_checks: Optional[int] = 0
    muted_checks: Optional[int] = 0
    target_frameworks: Optional[List[str]] = None
    created_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None

    class Config:
        from_attributes = True


# ==========================================
# 4. MUTE / UNMUTE SCHEMAS
# ==========================================

class MuteItem(BaseModel):
    check_id: str = Field(..., description="Check ID (e.g. cinder_volume_encryption)")
    resource_id: str = Field(..., description="Resource UID / ID or '*' / 'ALL' for entire control")
    resource_name: Optional[str] = Field(None, description="Display name of the resource")
    resource_type: Optional[str] = Field(None, description="Resource type (e.g. CinderVolume)")
    framework_id: Optional[str] = Field(None, description="Optional framework ID")
    reason: str = Field(..., description="Reason for muting (e.g. 'Risk Accepted', 'False Positive')")
    description: Optional[str] = Field(None, description="Optional detailed justification comment")


class MuteRequestPayload(BaseModel):
    integration_id: int = Field(..., description="ID of the registered cloud integration")
    items: Optional[List[MuteItem]] = Field(None, description="List of resource or control mute items for bulk muting")
    check_id: Optional[str] = Field(None, description="Check ID for single item muting")
    resource_id: Optional[str] = Field(None, description="Resource UID / ID or '*' / 'ALL' for single item muting")
    resource_name: Optional[str] = Field(None, description="Display name of the resource")
    resource_type: Optional[str] = Field(None, description="Resource type")
    framework_id: Optional[str] = Field(None, description="Optional framework ID")
    reason: Optional[str] = Field(None, description="Reason for muting")
    description: Optional[str] = Field(None, description="Optional detailed justification comment")


class UnmuteItem(BaseModel):
    check_id: str = Field(..., description="Check ID")
    resource_id: str = Field(..., description="Resource UID / ID or '*' / 'ALL' for entire control")


class UnmuteRequestPayload(BaseModel):
    integration_id: int = Field(..., description="ID of the registered cloud integration")
    items: Optional[List[UnmuteItem]] = Field(None, description="List of items for bulk unmuting")
    check_id: Optional[str] = Field(None, description="Check ID for single item unmuting")
    resource_id: Optional[str] = Field(None, description="Resource UID / ID or '*' / 'ALL' for single item unmuting")


# ==========================================
# 5. DASHBOARD ANALYTICS SCHEMAS
# ==========================================

class MajorGapItem(BaseModel):
    id: str
    title: str
    description: Optional[str] = None
    severity: str
    control_family: Optional[str] = None
    provider_name: Optional[str] = None
    integration_id: Optional[int] = None
    integration_name: Optional[str] = None
    failed_checks_count: int = 0


class ThreatScoreResponse(BaseModel):
    threat_score: float
    status_label: str
    severity_weighted_score: float
    raw_pass_percentage: float
    scanned_integrations_count: int
    major_gaps: List[MajorGapItem]


class CheckFindingsResponse(BaseModel):
    total_findings: int
    pass_findings: int
    fail_findings: int
    muted_findings: int = 0
    new_pass_findings: int
    new_fail_findings: int


class SeverityBreakdownItem(BaseModel):
    severity: str
    total_count: int
    pass_count: int
    fail_count: int
    percentage: float


class RiskSeverityResponse(BaseModel):
    total_findings: int
    severities: List[SeverityBreakdownItem]


class ResourceInventoryItem(BaseModel):
    category: str
    total_resources: int
    fail_findings: int
    pass_findings: int
    new_fail_findings: int
    new_pass_findings: int


class ResourceInventoryResponse(BaseModel):
    categories: List[ResourceInventoryItem] = Field(default_factory=list)
    inventory: Optional[List[ResourceInventoryItem]] = None


class ComplianceDashboardOverviewResponse(BaseModel):
    user_id: Optional[int] = None
    integration_id: Optional[int] = None
    provider_name: Optional[str] = None
    scanned_integrations_count: int
    threat_score: ThreatScoreResponse
    check_findings: CheckFindingsResponse
    risk_severity: RiskSeverityResponse
    resource_inventory: List[ResourceInventoryItem]
    last_scanned_at: Optional[datetime] = None


# ==========================================
# 6. KNOWLEDGE BASE & REMEDIATION SCHEMAS
# ==========================================

class KBExecutionSchema(BaseModel):
    action_id: str = Field(..., description="Executable action identifier, e.g. set_vm_config_field")
    params: Dict[str, Any] = Field(default_factory=dict, description="Action parameter values")
    min_risk: str = Field("medium", description="Minimum operational risk: low, medium, high")


class KBImpactSchema(BaseModel):
    downtime: bool = Field(False, description="Whether downtime is incurred")
    reboot_required: bool = Field(False, description="Whether host or guest reboot is required")
    notes: Optional[str] = Field(None, description="Operational impact notes")


class KBGuidanceSchema(BaseModel):
    prerequisites: List[str] = Field(default_factory=list, description="Prerequisites before applying")
    impact: KBImpactSchema = Field(default_factory=KBImpactSchema, description="Operational impact")
    failure_modes: List[str] = Field(default_factory=list, description="Known failure codes / faults")
    sources: List[Dict[str, Any]] = Field(default_factory=list, description="Authoritative sources with content hash")


class KBReviewSchema(BaseModel):
    status: str = Field("draft", description="draft, verified, or deprecated")
    verified_by: Optional[str] = None
    lab_verified_at: Optional[str] = None


class KBEntrySchema(BaseModel):
    control_id: str = Field(..., description="Unique control identifier, e.g. vm-8.vmotion-encrypted")
    provider: str = Field(..., description="Cloud provider: vmware, openstack, aws")
    platform: str = Field(..., description="Specific platform, e.g. vcenter, nova")
    version: str = Field("8.0", description="Target platform version")
    objective: Optional[str] = Field(None, description="Cross-cloud objective tag, e.g. encrypt_data_in_transit")
    resource_type: str = Field(..., description="Normalized resource type, e.g. compute.instance")
    execution: KBExecutionSchema
    guidance: KBGuidanceSchema
    review: Optional[KBReviewSchema] = None


class RemediationPlanDetail(BaseModel):
    root_cause: str
    operational_impact: Dict[str, Any]
    pyvmomi_script: str
    powercli_script: str
    rollback_script: str
    risk_level: str = "medium"


class RemediationProposalRequest(BaseModel):
    scan_id: Optional[int] = None
    integration_id: int
    control_id: str
    resource_id: str
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None
    provider: str = "vmware"
    observed_value: Optional[str] = None
    expected_value: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    remediation_mode: Optional[str] = "automated"


class RemediationChatRequest(BaseModel):
    remediation_id: Optional[int] = None
    control_id: str
    resource_id: str
    resource_name: Optional[str] = None
    message: str
    conversation_history: List[Dict[str, str]] = Field(default_factory=list)


class RemediationResponseSchema(BaseModel):
    id: int
    scan_id: Optional[int] = None
    integration_id: int
    control_id: str
    resource_id: str
    resource_name: Optional[str] = None
    resource_type: Optional[str] = None
    provider: str
    integration_name: Optional[str] = None
    scan_name: Optional[str] = None
    status: str
    plan: Dict[str, Any]
    execution_log: Optional[str] = None
    applied_by: Optional[str] = None
    applied_at: Optional[datetime] = None
    verified_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class RemediationHistoryResponseSchema(BaseModel):
    total: int
    status_counts: Dict[str, int]
    items: List[RemediationResponseSchema]

