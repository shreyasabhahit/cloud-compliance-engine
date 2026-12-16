"""
Unified Checks & Remediation Documentation Catalog for OpenStack and VMware.

Builds an always-up-to-date catalog from:
  - OpenStack: CHECK_REGISTRY + openstack_compliance_standards.json + kb_entries
  - VMware: vmware_scg_8_standards.json + kb_entries
"""
import csv
import io
import json
import os
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import KBEntry
from app.services.openstack_scanner import CHECK_REGISTRY


CUSTOM_OPENSTACK_CHECKS = {
    "identity_admin_role_least_privilege",
    "identity_endpoints_https_enabled",
    "identity_users_active_status",
    "networking_security_group_allows_all_egress",
}

OPENSTACK_CHECK_DOCS: Dict[str, Dict[str, str]] = {
    "blockstorage_snapshot_metadata_sensitive_data": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Snapshot",
        "pass_fail_rule": "PASS if snapshot metadata has no sensitive keys/private-key headers; FAIL otherwise.",
    },
    "blockstorage_snapshot_not_orphaned": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Snapshot",
        "pass_fail_rule": "PASS if snapshot volume_id references an existing Cinder volume (or 0 snapshots exist); FAIL if orphaned.",
    },
    "blockstorage_volume_backup_exists": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Volume",
        "pass_fail_rule": "PASS if volume has at least one Cinder backup; FAIL if none exist.",
    },
    "blockstorage_volume_encryption_enabled": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Volume",
        "pass_fail_rule": "PASS if volume is_encrypted=True; FAIL if unencrypted.",
    },
    "blockstorage_volume_metadata_sensitive_data": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Volume",
        "pass_fail_rule": "PASS if volume metadata contains no sensitive keys/PEM blocks; FAIL otherwise.",
    },
    "blockstorage_volume_multiattach_disabled": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Volume",
        "pass_fail_rule": "PASS if volume is_multiattach=False; FAIL if multiattach is enabled.",
    },
    "blockstorage_volume_not_unattached": {
        "service": "Cinder (Block Storage)",
        "resource_type": "OpenStack::Cinder::Volume",
        "pass_fail_rule": "PASS if volume has attachments or status != 'available'; FAIL if unattached ('available' with 0 attachments).",
    },
    "compute_instance_config_drive_enabled": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has_config_drive/config_drive=True; FAIL otherwise.",
    },
    "compute_instance_isolated_private_network": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has no floating IPs and is not attached to router:external networks; FAIL if exposed.",
    },
    "compute_instance_key_based_authentication": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has a non-empty Nova key_name configured; FAIL if missing.",
    },
    "compute_instance_locked_status_enabled": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance is_locked/locked=True; FAIL if unlocked.",
    },
    "compute_instance_metadata_sensitive_data": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if server metadata contains no sensitive keys/PEM headers; FAIL otherwise.",
    },
    "compute_instance_public_ip_exposed": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has no floating/public IP attached; FAIL if floating IP is attached.",
    },
    "compute_instance_security_groups_attached": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has at least one security group attached; FAIL if empty.",
    },
    "compute_instance_trusted_image_certificates": {
        "service": "Nova (Compute)",
        "resource_type": "OpenStack::Nova::Server",
        "pass_fail_rule": "PASS if instance has trusted_image_certificates configured; FAIL if unset.",
    },
    "identity_admin_role_least_privilege": {
        "service": "Keystone (Identity)",
        "resource_type": "OpenStack::Keystone::User",
        "pass_fail_rule": "PASS if user holds no admin-level role (except single-scope break-glass 'admin'); FAIL otherwise.",
    },
    "identity_endpoints_https_enabled": {
        "service": "Keystone (Identity)",
        "resource_type": "OpenStack::Keystone::Endpoint",
        "pass_fail_rule": "PASS if Keystone catalog endpoint URL starts with https://; FAIL for http://.",
    },
    "identity_users_active_status": {
        "service": "Keystone (Identity)",
        "resource_type": "OpenStack::Keystone::User",
        "pass_fail_rule": "PASS if Keystone user is_enabled=True; FAIL if disabled/inactive.",
    },
    "image_hw_mem_encryption_enabled": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "PASS if image property hw_mem_encryption=True; FAIL otherwise.",
    },
    "image_not_publicly_visible": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "PASS if image visibility != 'public'; FAIL if visibility == 'public'.",
    },
    "image_not_shared_with_multiple_projects": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "FAIL if image visibility == 'shared' and accepted member count > 5; PASS otherwise.",
    },
    "image_protected_status_enabled": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "PASS if image is_protected/protected=True; FAIL if unprotected.",
    },
    "image_secure_boot_enabled": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "PASS if image property os_secure_boot == 'required'; FAIL otherwise.",
    },
    "image_signature_verification_enabled": {
        "service": "Glance (Image)",
        "resource_type": "OpenStack::Glance::Image",
        "pass_fail_rule": "PASS if img_signature, img_signature_hash_method, img_signature_key_type, and img_signature_certificate_uuid are all set; FAIL otherwise.",
    },
    "networking_admin_state_down": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::Network",
        "pass_fail_rule": "PASS if network is_admin_state_up=True; FAIL if admin_state_up=False.",
    },
    "networking_port_security_disabled": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::Network / Port",
        "pass_fail_rule": "PASS if port_security_enabled=True on network/port; FAIL if disabled.",
    },
    "networking_security_group_allows_all_egress": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::SecurityGroup",
        "pass_fail_rule": "FAIL if any egress rule allows all ports/protocols to 0.0.0.0/0 or ::/0; PASS otherwise.",
    },
    "networking_security_group_allows_all_ingress_from_internet": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::SecurityGroup",
        "pass_fail_rule": "FAIL if any ingress rule allows all ports/protocols from 0.0.0.0/0 or ::/0; PASS otherwise.",
    },
    "networking_security_group_allows_rdp_from_internet": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::SecurityGroup",
        "pass_fail_rule": "FAIL if any ingress rule exposes TCP port 3389 to 0.0.0.0/0 or ::/0; PASS otherwise.",
    },
    "networking_security_group_allows_ssh_from_internet": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::SecurityGroup",
        "pass_fail_rule": "FAIL if any ingress rule exposes TCP port 22 to 0.0.0.0/0 or ::/0; PASS otherwise.",
    },
    "networking_subnet_dhcp_disabled": {
        "service": "Neutron (Network)",
        "resource_type": "OpenStack::Neutron::Subnet",
        "pass_fail_rule": "PASS if subnet is_dhcp_enabled/enable_dhcp=True; FAIL if DHCP is disabled.",
    },
    "objectstorage_container_acl_not_globally_shared": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "FAIL if read_ACL contains .r:* or *:*, or write_ACL contains *; PASS otherwise.",
    },
    "objectstorage_container_listing_disabled": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "FAIL if read_ACL contains .rlistings; PASS otherwise.",
    },
    "objectstorage_container_metadata_sensitive_data": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "PASS if container metadata contains no sensitive keys/PEM headers; FAIL otherwise.",
    },
    "objectstorage_container_public_read_acl_disabled": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "FAIL if read_ACL contains .r:*; PASS otherwise.",
    },
    "objectstorage_container_sync_not_enabled": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "FAIL if container sync_to header is configured; PASS if disabled.",
    },
    "objectstorage_container_versioning_enabled": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "PASS if versions_location or history_location is configured; FAIL otherwise.",
    },
    "objectstorage_container_write_acl_restricted": {
        "service": "Swift (Object Storage)",
        "resource_type": "OpenStack::Swift::Container",
        "pass_fail_rule": "FAIL if write_ACL contains * or *:*; PASS otherwise.",
    },
}

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _load_json(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _kb_lookup(db: Session) -> Dict[Tuple[str, str], KBEntry]:
    rows = db.query(KBEntry).all()
    out: Dict[Tuple[str, str], KBEntry] = {}
    for r in rows:
        out[(r.provider.lower(), r.control_id)] = r
    return out


def build_checks_catalog(
    db: Session,
    provider: Optional[str] = None,
    mode: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
) -> Dict[str, Any]:
    """Build unified, filterable catalog of OpenStack and VMware compliance checks & remediation docs."""
    kb_map = _kb_lookup(db)
    items: List[Dict[str, Any]] = []

    norm_prov = (provider or "all").strip().lower()
    if norm_prov in ("vsphere", "vcsa"):
        norm_prov = "vmware"

    # 1. OpenStack Catalog (38 checks)
    if norm_prov in ("all", "openstack"):
        os_std = _load_json(os.path.join(settings.CONFIG_DIR, "openstack_compliance_standards.json"))
        check_meta: Dict[str, Dict[str, Any]] = {}
        for fw in os_std.get("frameworks", []):
            fw_id = fw.get("id", "")
            for req in fw.get("requirements", []):
                sev = (req.get("severity") or "medium").lower()
                for cid in req.get("check_ids", []):
                    entry = check_meta.setdefault(cid, {
                        "severity": sev,
                        "control_family": req.get("control_family", "General"),
                        "framework_refs": [],
                        "descriptions": [],
                    })
                    if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(entry["severity"], 0):
                        entry["severity"] = sev
                    ref = f"{fw_id}:{req.get('id')}"
                    if ref not in entry["framework_refs"]:
                        entry["framework_refs"].append(ref)
                    if req.get("description") and req["description"] not in entry["descriptions"]:
                        entry["descriptions"].append(req["description"])

        for cid in sorted(CHECK_REGISTRY.keys()):
            kb = kb_map.get(("openstack", cid))
            doc = OPENSTACK_CHECK_DOCS.get(cid, {})
            meta = check_meta.get(cid, {})
            exec_data = kb.execution if (kb and kb.execution) else {}
            guidance = kb.guidance if (kb and kb.guidance) else {}
            params = exec_data.get("params") or {}
            impact = guidance.get("impact") or {}
            action_id = exec_data.get("action_id") or "manual_guidance"
            rem_mode = "guided" if action_id == "manual_guidance" else "automated"
            is_custom = cid in CUSTOM_OPENSTACK_CHECKS

            items.append({
                "provider": "openstack",
                "check_id": cid,
                "title": cid.replace("_", " ").title(),
                "service": doc.get("service", (kb.platform.title() if kb else "OpenStack")),
                "resource_type": doc.get("resource_type", (kb.resource_type if kb else "OpenStack::Resource")),
                "severity": meta.get("severity", "medium"),
                "control_family": meta.get("control_family", "Security"),
                "source_origin": "Custom Native Check (openstacksdk)" if is_custom else "Official Prowler v5.36.0 (native openstacksdk)",
                "pass_fail_rule": doc.get("pass_fail_rule", "Evaluated natively via openstacksdk snapshot."),
                "description": (meta.get("descriptions") or [""])[0],
                "framework_refs": meta.get("framework_refs", []),
                "remediation_mode": rem_mode,
                "action_id": action_id,
                "cli_command": params.get("official_openstack_cli", ""),
                "rollback_command": params.get("rollback_openstack_cli", ""),
                "downtime": bool(impact.get("downtime", False)),
                "reboot_required": bool(impact.get("reboot_required", False)),
                "impact_notes": impact.get("notes", ""),
                "prerequisites": guidance.get("prerequisites", []),
                "reference_url": ((guidance.get("sources") or [{}])[0]).get("url", ""),
                "kb_status": kb.review_status if kb else "missing",
            })

    # 2. VMware vSphere 8.0 Catalog (156 checks)
    if norm_prov in ("all", "vmware"):
        vm_std = _load_json(os.path.join(settings.CONFIG_DIR, "vmware_scg_8_standards.json"))
        for fw in vm_std.get("frameworks", []):
            fw_id = fw.get("id", "VMware-8.0")
            for req in fw.get("requirements", []):
                cid = req.get("id", "")
                kb = kb_map.get(("vmware", cid))
                exec_data = kb.execution if (kb and kb.execution) else {}
                guidance = kb.guidance if (kb and kb.guidance) else {}
                params = exec_data.get("params") or {}
                impact = guidance.get("impact") or {}
                action_id = exec_data.get("action_id") or "manual_guidance"
                rem_mode = "guided" if (not kb or action_id == "manual_guidance") else "automated"

                baseline = req.get("baseline_value", "")
                default_val = req.get("default_value", "")
                cfg_param = req.get("config_param", "")
                pass_fail = (
                    f"PASS if '{cfg_param}' matches baseline '{baseline}'"
                    if cfg_param and cfg_param != "N/A"
                    else f"PASS if compliant with baseline '{baseline or 'SCG 8.0'}'"
                )
                if default_val:
                    pass_fail += f" (default: '{default_val}')."

                refs = [f"{fw_id}:{cid}"]
                if req.get("disa_stig_id"):
                    refs.append(f"DISA-STIG:{req['disa_stig_id']}")
                if req.get("pci_dss_id"):
                    refs.append(f"PCI-DSS:{req['pci_dss_id']}")

                items.append({
                    "provider": "vmware",
                    "check_id": cid,
                    "title": req.get("title") or cid,
                    "service": req.get("component") or req.get("control_family") or "VMware vSphere",
                    "resource_type": req.get("target_type") or (kb.resource_type if kb else "VirtualMachine"),
                    "severity": (req.get("severity") or "medium").lower(),
                    "control_family": req.get("control_family", "VMware SCG 8.0"),
                    "source_origin": "VMware vSphere 8.0 Security Configuration Guide (pyVmomi)",
                    "pass_fail_rule": pass_fail,
                    "description": req.get("description", ""),
                    "framework_refs": refs,
                    "remediation_mode": rem_mode,
                    "action_id": action_id,
                    "cli_command": (
                        req.get("powercli_remediation")
                        or params.get("official_powercli_remediation")
                        or req.get("powercli_assessment")
                        or ""
                    ),
                    "rollback_command": f"Restore '{cfg_param}' to prior value via pyVmomi / PowerCLI" if cfg_param and cfg_param != "N/A" else "Restore prior configuration via vSphere Client",
                    "downtime": bool(impact.get("downtime", False)),
                    "reboot_required": bool(impact.get("reboot_required", False)),
                    "impact_notes": impact.get("notes") or req.get("potential_impact") or "",
                    "prerequisites": guidance.get("prerequisites", []),
                    "reference_url": ((guidance.get("sources") or [{}])[0]).get("url", "https://core.vmware.com/security-configuration-guide"),
                    "kb_status": kb.review_status if kb else "catalog_only",
                    "setting_location": req.get("setting_location", ""),
                    "config_param": cfg_param,
                    "baseline_value": baseline,
                })

    summary = {
        "total": len(items),
        "openstack_total": sum(1 for x in items if x["provider"] == "openstack"),
        "vmware_total": sum(1 for x in items if x["provider"] == "vmware"),
        "automated": sum(1 for x in items if x["remediation_mode"] == "automated"),
        "guided": sum(1 for x in items if x["remediation_mode"] == "guided"),
    }

    filtered = items
    if mode and mode.lower() not in ("all", ""):
        m_low = mode.strip().lower()
        filtered = [x for x in filtered if x["remediation_mode"] == m_low]
    if severity and severity.lower() not in ("all", ""):
        s_low = severity.strip().lower()
        filtered = [x for x in filtered if x["severity"] == s_low]
    if search and search.strip():
        terms = search.strip().lower().split()
        filtered = [
            x for x in filtered
            if all(
                t in (
                    f"{x['provider']} {x['check_id']} {x['title']} {x['service']} "
                    f"{x['resource_type']} {x['pass_fail_rule']} {x['description']} "
                    f"{x['cli_command']} {' '.join(x['framework_refs'])}"
                ).lower()
                for t in terms
            )
        ]

    return {
        "summary": summary,
        "total": len(filtered),
        "items": filtered,
    }


def export_catalog_bytes(catalog: Dict[str, Any], fmt: str = "csv") -> Tuple[bytes, str, str]:
    """Serialize the checks catalog into downloadable CSV, JSON, or Markdown bytes."""
    items = catalog.get("items", [])
    fmt_low = (fmt or "csv").strip().lower()

    if fmt_low == "json":
        payload = json.dumps(catalog, indent=2, ensure_ascii=False).encode("utf-8")
        return payload, "application/json", "compliance_checks_catalog.json"

    if fmt_low in ("md", "markdown"):
        lines = [
            "# Compliance Engine — Checks & Remediation Documentation Catalog",
            "",
            f"- **Total Checks:** {len(items)}",
            f"- **OpenStack Checks:** {sum(1 for i in items if i['provider'] == 'openstack')}",
            f"- **VMware Checks:** {sum(1 for i in items if i['provider'] == 'vmware')}",
            "",
            "| Provider | Check ID | Service | Severity | Mode | PASS / FAIL Criteria | CLI / PowerCLI Remediation |",
            "|---|---|---|---|---|---|---|",
        ]
        for x in items:
            cli = (x.get("cli_command") or "").replace("\n", " ").replace("|", "\\|")
            pf = (x.get("pass_fail_rule") or "").replace("\n", " ").replace("|", "\\|")
            lines.append(
                f"| {x['provider'].upper()} | `{x['check_id']}` | {x['service']} | {x['severity'].upper()} | {x['remediation_mode']} | {pf} | `{cli}` |"
            )
        return "\n".join(lines).encode("utf-8"), "text/markdown; charset=utf-8", "compliance_checks_catalog.md"

    # Default: CSV
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([
        "Provider",
        "Check ID",
        "Title",
        "Service / Component",
        "Resource Type",
        "Severity",
        "Control Family",
        "Source Origin",
        "PASS / FAIL Criteria",
        "Description",
        "Mapped Frameworks",
        "Remediation Mode",
        "Action ID",
        "CLI / PowerCLI Command",
        "Rollback Guidance",
        "Downtime",
        "Reboot Required",
        "Impact Notes",
        "Reference URL",
    ])
    for x in items:
        writer.writerow([
            x["provider"].upper(),
            x["check_id"],
            x["title"],
            x["service"],
            x["resource_type"],
            x["severity"].upper(),
            x["control_family"],
            x["source_origin"],
            x["pass_fail_rule"],
            x["description"],
            "; ".join(x.get("framework_refs") or []),
            x["remediation_mode"],
            x["action_id"],
            x["cli_command"],
            x["rollback_command"],
            x["downtime"],
            x["reboot_required"],
            x["impact_notes"],
            x["reference_url"],
        ])
    return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", "compliance_checks_catalog.csv"
