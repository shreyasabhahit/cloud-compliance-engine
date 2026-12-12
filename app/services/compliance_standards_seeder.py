import os
import json
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from app.config import settings
from app.db.models import ComplianceStandard

CONFIG_DIR = settings.CONFIG_DIR
OPENSTACK_STANDARDS_JSON = os.path.join(CONFIG_DIR, "openstack_compliance_standards.json")
VMWARE_SCG_8_JSON = os.path.join(CONFIG_DIR, "vmware_scg_8_standards.json")
VMWARE_STANDARDS_JSON = os.path.join(CONFIG_DIR, "vmware_compliance_standards.json")
AWS_STANDARDS_JSON = os.path.join(CONFIG_DIR, "aws_compliance_standards.json")


def _load_json_file(file_path: str) -> List[Dict[str, Any]]:
    if not os.path.exists(file_path):
        return []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("frameworks", [])
    except Exception as e:
        print(f"[WARN] Failed to read JSON file '{file_path}': {e}")
        return []


def seed_compliance_standards(db: Session) -> int:
    """
    Seeds baseline compliance standards (OpenStack, VMware vSphere, AWS) into
    the `compliance_standards` table on application startup if missing.
    """
    inserted_count = 0

    # 1. Seed OpenStack Frameworks
    existing_openstack = db.query(ComplianceStandard).filter(
        ComplianceStandard.provider_name == "openstack"
    ).count()

    if existing_openstack == 0:
        os_frameworks = _load_json_file(OPENSTACK_STANDARDS_JSON)
        for fw in os_frameworks:
            std = ComplianceStandard(
                framework_id=fw.get("id"),
                name=fw.get("name"),
                version=fw.get("version", "1.0"),
                provider_name="openstack",
                category=fw.get("category", "security"),
                description=fw.get("description", ""),
                is_active=True,
                is_custom=False,
                requirements=fw.get("requirements", []),
            )
            db.add(std)
            inserted_count += 1
        print(f"[INFO] Seeded {inserted_count} OpenStack compliance frameworks into DB.")

    # 2. Seed VMware vSphere Frameworks
    existing_vmware = db.query(ComplianceStandard).filter(
        ComplianceStandard.provider_name.in_(["vsphere", "vmware"])
    ).count()

    if existing_vmware == 0:
        vmware_inserted = 0
        vm_frameworks = _load_json_file(VMWARE_SCG_8_JSON) or _load_json_file(VMWARE_STANDARDS_JSON)
        for fw in vm_frameworks:
            std = ComplianceStandard(
                framework_id=fw.get("id"),
                name=fw.get("name"),
                version=fw.get("version", "8.0"),
                provider_name="vsphere",
                category=fw.get("category", "security"),
                description=fw.get("description", ""),
                is_active=True,
                is_custom=False,
                requirements=fw.get("requirements", []),
            )
            db.add(std)
            vmware_inserted += 1
            inserted_count += 1
        print(f"[INFO] Seeded {vmware_inserted} VMware compliance frameworks into DB.")

    # 3. Seed AWS Frameworks
    existing_aws = db.query(ComplianceStandard).filter(
        ComplianceStandard.provider_name == "aws"
    ).count()

    if existing_aws == 0:
        aws_inserted = 0
        aws_frameworks = _load_json_file(AWS_STANDARDS_JSON)
        for fw in aws_frameworks:
            std = ComplianceStandard(
                framework_id=fw.get("id"),
                name=fw.get("name"),
                version=fw.get("version", "1.0"),
                provider_name="aws",
                category=fw.get("category", "security"),
                description=fw.get("description", ""),
                is_active=True,
                is_custom=False,
                requirements=fw.get("requirements", []),
            )
            db.add(std)
            aws_inserted += 1
            inserted_count += 1
        print(f"[INFO] Seeded {aws_inserted} AWS compliance frameworks into DB.")

    if inserted_count > 0:
        db.commit()

    return inserted_count


def get_standards_for_provider(
    db: Session,
    provider_name: str,
    active_only: bool = True,
    target_framework_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Fetches compliance framework specs from DB for a given cloud provider.
    Falls back to disk JSON files if DB records are unavailable.
    """
    norm_provider = (provider_name or "openstack").lower()
    if norm_provider in ["vmware", "vsphere"]:
        norm_provider = "vsphere"

    query = db.query(ComplianceStandard).filter(
        ComplianceStandard.provider_name == norm_provider
    )

    if active_only:
        query = query.filter(ComplianceStandard.is_active == True)

    if target_framework_ids:
        query = query.filter(ComplianceStandard.framework_id.in_(target_framework_ids))

    records = query.all()

    if records:
        return [
            {
                "id": r.framework_id,
                "name": r.name,
                "version": r.version,
                "category": r.category,
                "description": r.description,
                "requirements": r.requirements or [],
            }
            for r in records
        ]

    # Fallback to disk JSON
    if norm_provider == "openstack":
        all_fw = _load_json_file(OPENSTACK_STANDARDS_JSON)
    elif norm_provider == "vsphere":
        all_fw = _load_json_file(VMWARE_SCG_8_JSON) or _load_json_file(VMWARE_STANDARDS_JSON)
    elif norm_provider == "aws":
        all_fw = _load_json_file(AWS_STANDARDS_JSON)
    else:
        all_fw = []

    if target_framework_ids:
        return [fw for fw in all_fw if fw.get("id") in target_framework_ids]
    return all_fw

