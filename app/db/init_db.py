from datetime import datetime, timedelta, timezone
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.config import settings
from app.db.session import engine, Base, SessionLocal
from app.db.models import User, CloudProvider, ComplianceScan, ChatSession, ChatMessage, resolve_scan_display_name
from app.auth.security import get_password_hash
from app.services.compliance_standards_seeder import seed_compliance_standards
from app.services.kb_loader import sync_kb_entries

DEFAULT_PROVIDERS = [
    {
        "provider_name": "vmware",
        "display_name": "VMware vSphere",
        "description": "Audit VMware ESXi 8.0 hypervisor hosts, virtual machines, and vSphere distributed switches against VMware SCG 8.0",
        "icon": "vmware",
        "is_active": True,
        "fields": [
            {
                "name": "vcenter_url",
                "label": "vCenter Host / URL",
                "type": "text",
                "required": True,
                "placeholder": "https://vcenter.example.com/sdk",
                "description": "Hostname, IP address, or SDK endpoint of the vCenter Server"
            },
            {
                "name": "username",
                "label": "vCenter Username",
                "type": "text",
                "required": True,
                "placeholder": "administrator@vsphere.local",
                "description": "vCenter account username with audit/read privileges"
            },
            {
                "name": "password",
                "label": "vCenter Password",
                "type": "password",
                "required": True,
                "placeholder": "••••••••",
                "description": "vCenter account password (stored securely with Fernet AES encryption)"
            }
        ]
    },
    {
        "provider_name": "vsphere",
        "display_name": "VMware vSphere (SDK)",
        "description": "Direct vSphere Management SDK connection via pyVmomi SmartConnect",
        "icon": "vmware",
        "is_active": True,
        "fields": [
            {
                "name": "vcenter_url",
                "label": "vCenter Host / URL",
                "type": "text",
                "required": True,
                "placeholder": "https://vcenter.example.com/sdk",
                "description": "Hostname, IP address, or SDK endpoint of the vCenter Server"
            },
            {
                "name": "username",
                "label": "vCenter Username",
                "type": "text",
                "required": True,
                "placeholder": "administrator@vsphere.local",
                "description": "vCenter account username"
            },
            {
                "name": "password",
                "label": "vCenter Password",
                "type": "password",
                "required": True,
                "placeholder": "••••••••",
                "description": "vCenter account password (stored securely with Fernet AES encryption)"
            }
        ]
    },
    {
        "provider_name": "openstack",
        "display_name": "OpenStack Cloud",
        "description": "Keystone v3 IAM, Nova Compute, Cinder Storage, and Neutron Network compliance audit",
        "icon": "openstack",
        "is_active": True,
        "fields": [
            {"name": "auth_url", "label": "Keystone Auth URL", "type": "text", "required": True, "placeholder": "https://keystone.example.com:5000/v3", "description": "Keystone Identity v3 endpoint"},
            {"name": "username", "label": "Username", "type": "text", "required": True, "placeholder": "admin", "description": "OpenStack user"},
            {"name": "password", "label": "Password", "type": "password", "required": True, "placeholder": "••••••••", "description": "OpenStack password"},
            {"name": "project_name", "label": "Project / Tenant Name", "type": "text", "required": True, "placeholder": "admin", "description": "Scope project/tenant name"},
            {"name": "user_domain_name", "label": "User Domain Name", "type": "text", "required": False, "placeholder": "Default", "description": "Domain for username"},
            {"name": "project_domain_name", "label": "Project Domain Name", "type": "text", "required": False, "placeholder": "Default", "description": "Domain for project"},
            {"name": "region_name", "label": "Region Name", "type": "text", "required": False, "placeholder": "RegionOne", "description": "OpenStack region"}
        ]
    },
    {
        "provider_name": "aws",
        "display_name": "Amazon Web Services (AWS)",
        "description": "AWS IAM, S3, EC2, CloudTrail, and KMS compliance auditing against CIS AWS Foundations Benchmark",
        "icon": "aws",
        "is_active": True,
        "fields": [
            {"name": "aws_access_key_id", "label": "AWS Access Key ID", "type": "text", "required": True, "placeholder": "AKIA...", "description": "AWS programmatic access key ID"},
            {"name": "aws_secret_access_key", "label": "AWS Secret Access Key", "type": "password", "required": True, "placeholder": "••••••••", "description": "AWS secret access key"},
            {"name": "region_name", "label": "Default AWS Region", "type": "text", "required": False, "placeholder": "us-east-1", "description": "AWS region to audit"},
            {"name": "aws_session_token", "label": "AWS Session Token (Optional)", "type": "password", "required": False, "placeholder": "Optional STS token", "description": "Temporary STS session token"}
        ]
    }
]


def seed_cloud_providers(db: Session) -> int:
    """
    Seeds initial default cloud providers and their fields if not already existing in DB.
    Never overwrites existing rows so user DB customizations are preserved.
    """
    new_seeded = 0
    for prov_data in DEFAULT_PROVIDERS:
        existing = db.query(CloudProvider).filter(CloudProvider.provider_name == prov_data["provider_name"]).first()
        if not existing:
            provider = CloudProvider(
                provider_name=prov_data["provider_name"],
                display_name=prov_data["display_name"],
                description=prov_data["description"],
                icon=prov_data["icon"],
                is_active=prov_data["is_active"],
                fields=prov_data["fields"],
            )
            db.add(provider)
            new_seeded += 1
    if new_seeded > 0:
        db.commit()
    return new_seeded


def init_db(db: Session = None) -> None:
    """
    Initializes database tables, seeds initial administrator users,
    seeds default cloud provider fields metadata, and seeds compliance standards specs.
    """
    print("[INIT] Creating database tables if not exist...")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE compliance_scans ADD COLUMN IF NOT EXISTS scan_name VARCHAR;"))

    close_session_at_end = False
    if db is None:
        db = SessionLocal()
        close_session_at_end = True

    try:
        unnamed_scans = db.query(ComplianceScan).filter(ComplianceScan.scan_name.is_(None)).all()
        if unnamed_scans:
            for s in unnamed_scans:
                s.scan_name = resolve_scan_display_name(s.integration_name, s.created_at)
            db.commit()
        # 1. Ensure Default Admin Users exist
        admin_emails = [
            ("admin@compliance.local", "Compliance Administrator", "admin123", "superadmin"),
            ("super_admin@tcs.com", "TCS Super Admin", "admin123", "superadmin"),
        ]

        for email, name, pwd, role in admin_emails:
            existing_user = db.query(User).filter(User.user_email == email).first()
            if not existing_user:
                admin_user = User(
                    user_email=email,
                    user_name=name,
                    hashed_password=get_password_hash(pwd),
                    role=role,
                    is_active=True,
                )
                db.add(admin_user)
                db.commit()
                print(f"[INIT] Seeded initial admin account: {email}")

        # 2. Seed Cloud Provider fields metadata in DB (if not already in DB)
        seeded_prov_count = seed_cloud_providers(db)
        if seeded_prov_count > 0:
            print(f"[INIT] Cloud provider fields metadata seeded: {seeded_prov_count} providers.")

        # 3. Seed baseline Compliance Standards (OpenStack, VMware, AWS)
        seeded_count = seed_compliance_standards(db)
        print(f"[INIT] Compliance standards verified/seeded: {seeded_count} new frameworks.")

        # 4. Sweep and recover any orphaned scans stuck in RUNNING/QUEUED from prior server restarts
        recovered_count = recover_orphaned_scans(db)
        if recovered_count > 0:
            print(f"[INIT] Recovered {recovered_count} interrupted/orphaned scan(s).")

        # 5. Sync Knowledge Base remediation entries from local knowledge_base/ folder
        kb_added, kb_updated = sync_kb_entries(db)
        if kb_added > 0 or kb_updated > 0:
            print(f"[INIT] Synced Knowledge Base: {kb_added} added, {kb_updated} updated.")

    except Exception as e:
        print(f"[ERROR] Database initialization failed: {e}")
        db.rollback()
        raise
    finally:
        if close_session_at_end:
            db.close()


def recover_orphaned_scans(db: Session = None) -> int:
    """
    Marks stuck RUNNING or QUEUED scans as FAILED.
    When Celery is enabled, Uvicorn startup only fails stale scans older than
    SCAN_ORPHAN_TIMEOUT_MINUTES so active Celery worker scans are not interrupted.
    """
    close_session_at_end = False
    if db is None:
        db = SessionLocal()
        close_session_at_end = True

    try:
        query = db.query(ComplianceScan).filter(
            ComplianceScan.status.in_(["RUNNING", "QUEUED"])
        )
        if settings.CELERY_ENABLED:
            cutoff = datetime.now(timezone.utc) - timedelta(minutes=settings.SCAN_ORPHAN_TIMEOUT_MINUTES)
            query = query.filter(ComplianceScan.created_at < cutoff)

        orphaned = query.all()

        if not orphaned:
            return 0

        now = datetime.now(timezone.utc)
        for s in orphaned:
            s.status = "FAILED"
            s.error_message = (
                f"Scan timed out after exceeding {settings.SCAN_ORPHAN_TIMEOUT_MINUTES} minutes in {s.status} state."
                if settings.CELERY_ENABLED
                else "Scan interrupted: Application server restarted before scan completion."
            )
            s.completed_at = now

        db.commit()
        print(f"[CLEANUP] Marked {len(orphaned)} orphaned scan(s) as FAILED.")
        return len(orphaned)
    except Exception as e:
        db.rollback()
        print(f"[WARN] Failed to recover orphaned scans on startup: {e}")
        return 0
    finally:
        if close_session_at_end:
            db.close()


if __name__ == "__main__":
    init_db()

