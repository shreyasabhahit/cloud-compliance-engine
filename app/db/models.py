import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Text, Boolean, Float, DateTime,
    ForeignKey, Table, JSON, LargeBinary, UniqueConstraint, Index, func, text
)
from sqlalchemy.orm import relationship
from app.db.session import Base


def resolve_scan_display_name(
    integration_name: str,
    created_at: datetime = None,
    custom_name: str = None,
) -> str:
    """Return a friendly scan run label without exposing numeric database IDs."""
    if custom_name and str(custom_name).strip():
        return str(custom_name).strip()
    dt = created_at or datetime.now(timezone.utc)
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    return f"{integration_name} · {dt.strftime('%b %d, %H:%M')}"

class User(Base):
    __tablename__ = "users"

    user_id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_name = Column(String, nullable=False)
    user_email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="admin", nullable=False)  # "superadmin", "admin", "viewer"
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    api_keys = relationship("ApiKey", back_populates="user", cascade="all, delete-orphan")
    integrations = relationship("ApiIntegration", back_populates="user", cascade="all, delete-orphan")
    compliance_scans = relationship("ComplianceScan", back_populates="user", cascade="all, delete-orphan")
    mute_rules = relationship("ComplianceMuteRule", back_populates="user", cascade="all, delete-orphan")
    chat_sessions = relationship("ChatSession", back_populates="user", cascade="all, delete-orphan")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    key_hash = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    user_email = Column(String, ForeignKey("users.user_email", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)

    user = relationship("User", back_populates="api_keys")


class ApiIntegration(Base):
    __tablename__ = "api_integration"

    integration_id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String, nullable=False)
    provider_name = Column(String, nullable=False)  # "openstack", "vsphere", "aws", etc.
    is_change = Column(Boolean, nullable=False, default=True, server_default=text("TRUE"))
    auth_data = Column(JSON, nullable=True)
    auth_encrypt = Column(JSON, nullable=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    
    connection_status = Column(String, default="pending")  # "pending", "success", "failed"
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    sync_status = Column(String, nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    sync_error = Column(Text, nullable=True)

    # Audit & schedule tracking
    last_scanned_at = Column(DateTime(timezone=True), nullable=True)
    scan_schedule = Column(String, nullable=True, default=None)  # "daily", "weekly", "monthly", "hourly", or cron
    is_schedule_enabled = Column(Boolean, default=False, nullable=False, server_default=text("FALSE"))
    next_scan_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    @property
    def added_at(self):
        """Friendly alias for created_at representing when the integration was added."""
        return self.created_at

    user = relationship("User", back_populates="integrations")
    compliance_scans = relationship("ComplianceScan", back_populates="integration", cascade="all, delete-orphan")


class ComplianceScan(Base):
    """
    Tracks metadata for each compliance scan execution.
    """
    __tablename__ = "compliance_scans"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_uuid = Column(String, unique=True, index=True, default=lambda: str(uuid.uuid4()))
    scan_name = Column(String, nullable=True)
    integration_id = Column(Integer, ForeignKey("api_integration.integration_id", ondelete="CASCADE"), nullable=False, index=True)
    integration_name = Column(String, nullable=False)
    provider_name = Column(String, nullable=False)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String, default="QUEUED", index=True)  # QUEUED, RUNNING, COMPLETED, FAILED

    overall_compliance_score = Column(Float, default=0.0)
    overall_framework_score = Column(Float, default=0.0)
    overall_strict_score = Column(Float, default=0.0)

    # Check counters
    total_checks = Column(Integer, default=0)
    passed_checks = Column(Integer, default=0)
    failed_checks = Column(Integer, default=0)
    muted_checks = Column(Integer, default=0)

    # Requirement counters
    total_requirements = Column(Integer, default=0)
    passed_requirements = Column(Integer, default=0)
    failed_requirements = Column(Integer, default=0)

    target_frameworks = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User", back_populates="compliance_scans")
    integration = relationship("ApiIntegration", back_populates="compliance_scans")
    reports = relationship("ComplianceReport", back_populates="scan", cascade="all, delete-orphan")

    @property
    def display_name(self) -> str:
        return resolve_scan_display_name(self.integration_name, self.created_at, self.scan_name)


class ComplianceReport(Base):
    """
    Stores compressed binary BLOBs of full compliance scorecard JSON & raw findings.
    Compresses data with zlib/gzip for minimal database footprint.
    """
    __tablename__ = "compliance_reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("compliance_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    report_data = Column(LargeBinary, nullable=True)
    native_findings_data = Column(LargeBinary, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    scan = relationship("ComplianceScan", back_populates="reports")


class ComplianceStandard(Base):
    """
    Stores versioned compliance frameworks, controls, and check ID specs grouped by cloud provider.
    """
    __tablename__ = "compliance_standards"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    framework_id = Column(String, nullable=False, index=True)  # e.g. "CIS-8.1", "VMware-SCG-8.0", "CIS-AWS-3.0"
    name = Column(String, nullable=False)                      # e.g. "CIS Controls 8.1"
    version = Column(String, nullable=False)                   # e.g. "8.1"
    provider_name = Column(String, nullable=False, index=True) # "openstack", "vsphere", "aws"
    category = Column(String, default="security")              # "security", "privacy"
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)                  # Enable/disable framework
    is_custom = Column(Boolean, default=False)                 # Built-in vs User-created
    requirements = Column(JSON, nullable=False, default=list)  # Requirements & check IDs spec

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("provider_name", "framework_id", "version", name="uq_provider_framework_version"),
    )


class ComplianceMuteRule(Base):
    """
    Stores integration-specific resource-level mute / suppression rules for compliance checks.
    """
    __tablename__ = "compliance_mute_rules"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    integration_id = Column(Integer, ForeignKey("api_integration.integration_id", ondelete="CASCADE"), nullable=False, index=True)

    check_id = Column(String, nullable=False, index=True)       # e.g. "cinder_volume_encryption"
    resource_id = Column(String, nullable=False, index=True)    # e.g. "vol-prod-db-01" or "*"
    resource_name = Column(String, nullable=True)               # e.g. "prod-db-volume"
    resource_type = Column(String, nullable=True)               # e.g. "CinderVolume"
    framework_id = Column(String, nullable=True)                # e.g. "CIS-8.1" or null (all)

    reason = Column(String, nullable=False)                     # "Risk Accepted", "False Positive", etc.
    description = Column(Text, nullable=True)                   # Justification
    muted_by = Column(String, nullable=True)
    is_active = Column(Boolean, default=True, index=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    integration = relationship("ApiIntegration")
    user = relationship("User", back_populates="mute_rules")

    __table_args__ = (
        UniqueConstraint("integration_id", "check_id", "resource_id", name="uq_integration_check_resource_mute"),
    )


class CloudProvider(Base):
    """
    Stores cloud provider definitions, display metadata, and required input fields specs in the DB.
    Allows managing provider configuration and credential requirements directly in the database without code changes.
    """
    __tablename__ = "cloud_providers"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    provider_name = Column(String, unique=True, index=True, nullable=False)  # e.g. "vmware", "vsphere", "openstack", "aws"
    display_name = Column(String, nullable=False)                            # e.g. "VMware vSphere"
    description = Column(Text, nullable=True)
    icon = Column(String, nullable=True)                                     # Icon name or identifier
    is_active = Column(Boolean, default=True, nullable=False)
    fields = Column(JSON, nullable=False, default=list)                      # List of field spec dicts

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class KBEntry(Base):
    """
    Stores the runtime copy of the verified executable remediation catalog and guidance.
    Git is the source of truth; this table acts as a fast-query cache indexed for runtime lookups.
    """
    __tablename__ = "kb_entries"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    control_id = Column(String(100), nullable=False, index=True)  # e.g. "vm-8.vmotion-encrypted"
    provider = Column(String(50), nullable=False, index=True)    # "vmware", "openstack", "aws"
    platform = Column(String(50), nullable=False)                # "vcenter", "nova", "iam"
    version = Column(String(20), nullable=False)                 # "8.0"
    objective = Column(String(100), nullable=True, index=True)   # "encrypt_data_in_transit"
    resource_type = Column(String(100), nullable=False)          # "compute.instance"

    execution = Column(JSON, nullable=False)                     # action_id, params, min_risk
    guidance = Column(JSON, nullable=False)                      # impact, prerequisites, failure_modes, sources
    review_status = Column(String(20), default="draft", index=True)  # "draft", "verified", "deprecated"
    review = Column(JSON, nullable=True)                         # verified_by, lab_verified_at

    content_hash = Column(String(64), nullable=False)            # SHA-256 of source file
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("control_id", "provider", "platform", "version", name="uq_kb_entry"),
    )


class ComplianceRemediation(Base):
    """
    Tracks the remediation lifecycle for compliance findings: proposal, human approval,
    execution on target infrastructure, and verification.
    """
    __tablename__ = "compliance_remediations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("compliance_scans.id", ondelete="SET NULL"), nullable=True, index=True)
    integration_id = Column(Integer, ForeignKey("api_integration.integration_id", ondelete="CASCADE"), nullable=False, index=True)
    control_id = Column(String(100), nullable=False, index=True)
    resource_id = Column(String(255), nullable=False, index=True)
    resource_name = Column(String(255), nullable=True)
    resource_type = Column(String(100), nullable=True)
    provider = Column(String(50), nullable=False, default="vmware")

    status = Column(String(30), default="PROPOSED", index=True)
    # PROPOSED, APPROVED, APPLYING, VERIFIED, FAILED, ROLLED_BACK

    plan = Column(JSON, nullable=False)
    # {
    #   "root_cause": "...",
    #   "operational_impact": {"downtime": false, "reboot_required": false, "notes": "..."},
    #   "pyvmomi_script": "...",
    #   "powercli_script": "...",
    #   "rollback_script": "...",
    #   "risk_level": "low"
    # }

    execution_log = Column(Text, nullable=True)
    applied_by = Column(String(100), nullable=True)
    applied_at = Column(DateTime(timezone=True), nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    scan = relationship("ComplianceScan")
    integration = relationship("ApiIntegration")


class ChatSession(Base):
    """
    Durable AI Advisor conversation session scoped by user_id.
    Stores rolling summarization metadata alongside PostgreSQL message history.
    """
    __tablename__ = "chat_sessions"

    session_id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(Integer, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False, default="New Chat")
    running_summary = Column(Text, nullable=True)
    summarized_up_to_msg_id = Column(Integer, nullable=False, default=0)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), index=True)

    user = relationship("User", back_populates="chat_sessions")
    messages = relationship(
        "ChatMessage",
        back_populates="session",
        cascade="all, delete-orphan",
        order_by="ChatMessage.id.asc()",
    )

    __table_args__ = (
        Index("ix_chat_sessions_user_updated", "user_id", "updated_at"),
    )


class ChatMessage(Base):
    """
    Single user or assistant turn in an AI Advisor ChatSession, preserving trace metadata.
    """
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(String(36), ForeignKey("chat_sessions.session_id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(20), nullable=False)  # "user" or "assistant"
    content = Column(Text, nullable=False)
    trace_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    session = relationship("ChatSession", back_populates="messages")

    __table_args__ = (
        Index("ix_chat_messages_session_id_id", "session_id", "id"),
    )
