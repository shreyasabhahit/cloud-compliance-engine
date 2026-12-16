"""
Native OpenStack remediation executor & rollback handler using openstacksdk.

Implements safe, reversible 1-click fixes with pre-change rollback snapshots
and closed-loop verification against live OpenStack APIs.
"""
from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.db.models import ApiIntegration, ComplianceRemediation, KBEntry
from app.services.cloud_manager import OpenStackManager
from app.services.openstack_scanner import (
    _as_bool,
    _attr,
    _find_sensitive_keys,
    _is_internet_cidr,
    _rule_allows_all_ports,
    _rule_covers_port,
)


OPENSTACK_CONTROL_FALLBACKS: Dict[str, Tuple[str, Dict[str, Any]]] = {
    "compute_instance_locked_status_enabled": ("openstack_lock_server", {}),
    "compute_instance_metadata_sensitive_data": ("openstack_strip_sensitive_metadata", {"target_kind": "server"}),
    "image_protected_status_enabled": ("openstack_set_image_protected", {"is_protected": True}),
    "image_not_publicly_visible": ("openstack_set_image_visibility", {"visibility": "private"}),
    "networking_admin_state_down": ("openstack_enable_network_admin_state", {"is_admin_state_up": True}),
    "networking_security_group_allows_ssh_from_internet": (
        "openstack_revoke_sg_internet_rule",
        {"mode": "ssh", "port": 22},
    ),
    "networking_security_group_allows_rdp_from_internet": (
        "openstack_revoke_sg_internet_rule",
        {"mode": "rdp", "port": 3389},
    ),
    "networking_security_group_allows_all_ingress_from_internet": (
        "openstack_revoke_sg_internet_rule",
        {"mode": "all_ingress"},
    ),
    "networking_security_group_allows_all_egress": (
        "openstack_revoke_sg_internet_rule",
        {"mode": "all_egress"},
    ),
    "networking_port_security_disabled": (
        "openstack_enable_port_security",
        {"is_port_security_enabled": True},
    ),
    "networking_subnet_dhcp_disabled": (
        "openstack_enable_subnet_dhcp",
        {"is_dhcp_enabled": True},
    ),
    "blockstorage_volume_backup_exists": ("openstack_create_volume_backup", {}),
    "blockstorage_volume_metadata_sensitive_data": ("openstack_strip_sensitive_metadata", {"target_kind": "volume"}),
    "blockstorage_snapshot_metadata_sensitive_data": ("openstack_strip_sensitive_metadata", {"target_kind": "snapshot"}),
    "objectstorage_container_metadata_sensitive_data": ("openstack_strip_sensitive_metadata", {"target_kind": "container"}),
    "objectstorage_container_acl_not_globally_shared": ("openstack_harden_swift_container", {"mode": "acl_global"}),
    "objectstorage_container_public_read_acl_disabled": ("openstack_harden_swift_container", {"mode": "public_read"}),
    "objectstorage_container_listing_disabled": ("openstack_harden_swift_container", {"mode": "listing"}),
    "objectstorage_container_write_acl_restricted": ("openstack_harden_swift_container", {"mode": "write_acl"}),
    "objectstorage_container_sync_not_enabled": ("openstack_harden_swift_container", {"mode": "disable_sync"}),
    "objectstorage_container_versioning_enabled": ("openstack_harden_swift_container", {"mode": "enable_versioning"}),
}


def _save_rollback_snapshot(remediation: ComplianceRemediation, action_id: str, snapshot: Dict[str, Any]) -> None:
    """Persist pre-change state inside remediation.plan for safe 1-click rollback."""
    plan_copy = dict(remediation.plan or {})
    plan_copy["rollback_snapshot"] = {"action_id": action_id, **snapshot}
    remediation.plan = plan_copy


def _sg_rule_matches_mode(rule: Dict[str, Any], mode: str) -> bool:
    """Match the exact Neutron security group rule semantics used by openstack_scanner."""
    direction = str(rule.get("direction") or "").lower()
    if not _is_internet_cidr(rule.get("remote_ip_prefix")):
        return False
    if mode == "ssh":
        return direction == "ingress" and _rule_covers_port(rule, 22)
    if mode == "rdp":
        return direction == "ingress" and _rule_covers_port(rule, 3389)
    if mode == "all_ingress":
        return direction == "ingress" and _rule_allows_all_ports(rule)
    if mode == "all_egress":
        return direction == "egress" and _rule_allows_all_ports(rule)
    return False


def _resolve_action(db: Session, remediation: ComplianceRemediation) -> Tuple[str, Dict[str, Any]]:
    kb_entry = db.query(KBEntry).filter(
        KBEntry.control_id == remediation.control_id,
        KBEntry.provider == "openstack",
    ).first()
    if kb_entry and kb_entry.execution and kb_entry.execution.get("action_id"):
        return kb_entry.execution["action_id"], dict(kb_entry.execution.get("params") or {})
    return OPENSTACK_CONTROL_FALLBACKS.get(remediation.control_id, ("", {}))


def _apply_lock_server(conn: Any, remediation: ComplianceRemediation, action_id: str) -> Tuple[bool, str]:
    srv = conn.compute.get_server(remediation.resource_id)
    prev_locked = _as_bool(_attr(srv, "is_locked", "locked", default=False))
    _save_rollback_snapshot(remediation, action_id, {
        "server_id": str(srv.id),
        "previous_locked": prev_locked,
    })

    conn.compute.lock_server(srv.id)
    time.sleep(0.5)
    updated = conn.compute.get_server(srv.id)
    now_locked = _as_bool(_attr(updated, "is_locked", "locked", default=False))
    if now_locked:
        return True, f"SUCCESS: Verified instance '{updated.name}' ({updated.id}) is now locked (is_locked=True)."
    return False, f"Verification failed: instance '{updated.name}' still reports is_locked={now_locked}."


def _apply_image_protected(
    conn: Any, remediation: ComplianceRemediation, action_id: str, params: Dict[str, Any]
) -> Tuple[bool, str]:
    img = conn.image.get_image(remediation.resource_id)
    prev_protected = _as_bool(_attr(img, "is_protected", "protected", default=False))
    target_val = bool(params.get("is_protected", True))
    _save_rollback_snapshot(remediation, action_id, {
        "image_id": str(img.id),
        "previous_protected": prev_protected,
    })

    conn.image.update_image(img.id, is_protected=target_val)
    time.sleep(0.5)
    updated = conn.image.get_image(img.id)
    now_protected = _as_bool(_attr(updated, "is_protected", "protected", default=False))
    if now_protected == target_val:
        return True, f"SUCCESS: Verified Glance image '{updated.name}' ({updated.id}) is_protected={now_protected}."
    return False, f"Verification failed: Glance image '{updated.name}' reports is_protected={now_protected}."


def _apply_image_visibility(
    conn: Any, remediation: ComplianceRemediation, action_id: str, params: Dict[str, Any]
) -> Tuple[bool, str]:
    img = conn.image.get_image(remediation.resource_id)
    prev_vis = str(_attr(img, "visibility", default="public"))
    target_vis = str(params.get("visibility", "private"))
    _save_rollback_snapshot(remediation, action_id, {
        "image_id": str(img.id),
        "previous_visibility": prev_vis,
    })

    conn.image.update_image(img.id, visibility=target_vis)
    time.sleep(0.5)
    updated = conn.image.get_image(img.id)
    now_vis = str(_attr(updated, "visibility", default=""))
    if now_vis == target_vis:
        return True, f"SUCCESS: Verified Glance image '{updated.name}' visibility changed '{prev_vis}' -> '{now_vis}'."
    return False, f"Verification failed: Glance image '{updated.name}' visibility is '{now_vis}' (expected '{target_vis}')."


def _apply_revoke_sg_rules(
    conn: Any, remediation: ComplianceRemediation, action_id: str, params: Dict[str, Any]
) -> Tuple[bool, str]:
    mode = str(params.get("mode", "")).strip()
    if not mode:
        return False, f"Missing security group remediation mode for '{remediation.control_id}'."

    sg = conn.network.get_security_group(remediation.resource_id)
    rules = _attr(sg, "security_group_rules", default=[]) or []
    matching = [r for r in rules if isinstance(r, dict) and _sg_rule_matches_mode(r, mode)]

    if not matching:
        _save_rollback_snapshot(remediation, action_id, {
            "security_group_id": str(sg.id),
            "mode": mode,
            "deleted_rules": [],
        })
        return True, f"SUCCESS: Security group '{sg.name}' ({sg.id}) already has no matching '{mode}' internet rules."

    saved_rules: List[Dict[str, Any]] = []
    for r in matching:
        spec = {
            "security_group_id": str(sg.id),
            "direction": r.get("direction"),
            "ethertype": r.get("ethertype") or "IPv4",
            "protocol": r.get("protocol"),
            "port_range_min": r.get("port_range_min"),
            "port_range_max": r.get("port_range_max"),
            "remote_ip_prefix": r.get("remote_ip_prefix"),
            "description": r.get("description"),
        }
        saved_rules.append({k: v for k, v in spec.items() if v is not None})

    _save_rollback_snapshot(remediation, action_id, {
        "security_group_id": str(sg.id),
        "mode": mode,
        "deleted_rules": saved_rules,
    })

    for r in matching:
        conn.network.delete_security_group_rule(r["id"], ignore_missing=True)

    time.sleep(0.5)
    updated_sg = conn.network.get_security_group(sg.id)
    remaining = [
        r for r in (_attr(updated_sg, "security_group_rules", default=[]) or [])
        if isinstance(r, dict) and _sg_rule_matches_mode(r, mode)
    ]
    if not remaining:
        return True, (
            f"SUCCESS: Deleted {len(matching)} offending '{mode}' internet rule(s) from security group "
            f"'{updated_sg.name}' ({updated_sg.id}) and verified none remain."
        )
    return False, f"Verification failed: {len(remaining)} matching '{mode}' rule(s) still present on '{updated_sg.name}'."


def _apply_enable_port_security(
    conn: Any, remediation: ComplianceRemediation, action_id: str
) -> Tuple[bool, str]:
    rtype = (remediation.resource_type or "").lower()
    is_network = "network" in rtype and "port" not in rtype

    if is_network:
        net = conn.network.get_network(remediation.resource_id)
        prev = _as_bool(_attr(net, "is_port_security_enabled", "port_security_enabled", default=False))
        _save_rollback_snapshot(remediation, action_id, {
            "target_kind": "network",
            "resource_id": str(net.id),
            "previous_enabled": prev,
        })
        conn.network.update_network(net.id, is_port_security_enabled=True)
        time.sleep(0.5)
        updated = conn.network.get_network(net.id)
        now_enabled = _as_bool(_attr(updated, "is_port_security_enabled", "port_security_enabled", default=False))
        kind_label = "network"
    else:
        port = conn.network.get_port(remediation.resource_id)
        prev = _as_bool(_attr(port, "is_port_security_enabled", "port_security_enabled", default=False))
        _save_rollback_snapshot(remediation, action_id, {
            "target_kind": "port",
            "resource_id": str(port.id),
            "previous_enabled": prev,
        })
        conn.network.update_port(port.id, is_port_security_enabled=True)
        time.sleep(0.5)
        updated = conn.network.get_port(port.id)
        now_enabled = _as_bool(_attr(updated, "is_port_security_enabled", "port_security_enabled", default=False))
        kind_label = "port"

    if now_enabled:
        return True, f"SUCCESS: Verified Neutron {kind_label} '{remediation.resource_id}' port_security_enabled=True."
    return False, f"Verification failed: Neutron {kind_label} '{remediation.resource_id}' reports port_security_enabled={now_enabled}."


def _apply_enable_subnet_dhcp(
    conn: Any, remediation: ComplianceRemediation, action_id: str
) -> Tuple[bool, str]:
    sub = conn.network.get_subnet(remediation.resource_id)
    prev = _as_bool(_attr(sub, "is_dhcp_enabled", "enable_dhcp", default=False))
    _save_rollback_snapshot(remediation, action_id, {
        "subnet_id": str(sub.id),
        "previous_dhcp_enabled": prev,
    })

    conn.network.update_subnet(sub.id, is_dhcp_enabled=True)
    time.sleep(0.5)
    updated = conn.network.get_subnet(sub.id)
    now_dhcp = _as_bool(_attr(updated, "is_dhcp_enabled", "enable_dhcp", default=False))
    if now_dhcp:
        return True, f"SUCCESS: Verified Neutron subnet '{updated.name}' ({updated.id}) is_dhcp_enabled=True."
    return False, f"Verification failed: Neutron subnet '{updated.name}' reports is_dhcp_enabled={now_dhcp}."


def _apply_enable_network_admin_state(
    conn: Any, remediation: ComplianceRemediation, action_id: str
) -> Tuple[bool, str]:
    net = conn.network.get_network(remediation.resource_id)
    prev = _as_bool(_attr(net, "is_admin_state_up", "admin_state_up", default=False))
    _save_rollback_snapshot(remediation, action_id, {
        "network_id": str(net.id),
        "previous_admin_state_up": prev,
    })

    conn.network.update_network(net.id, is_admin_state_up=True)
    time.sleep(0.5)
    updated = conn.network.get_network(net.id)
    now_up = _as_bool(_attr(updated, "is_admin_state_up", "admin_state_up", default=False))
    if now_up:
        return True, f"SUCCESS: Verified Neutron network '{updated.name}' ({updated.id}) is_admin_state_up=True."
    return False, f"Verification failed: Neutron network '{updated.name}' reports is_admin_state_up={now_up}."


def _apply_create_volume_backup(
    conn: Any, remediation: ComplianceRemediation, action_id: str
) -> Tuple[bool, str]:
    vol = conn.block_storage.get_volume(remediation.resource_id)
    existing = [
        b for b in conn.block_storage.backups(all_projects=True)
        if str(_attr(b, "volume_id", default="")) == str(vol.id)
    ] if hasattr(conn.block_storage, "backups") else []
    if existing:
        _save_rollback_snapshot(remediation, action_id, {
            "volume_id": str(vol.id),
            "created_backup_id": None,
        })
        return True, f"SUCCESS: Volume '{vol.name or vol.id}' already has Cinder backup coverage ({len(existing)} backup(s))."

    backup_name = f"compliance-backup-{str(vol.id)[:8]}"
    created = conn.block_storage.create_backup(
        volume_id=str(vol.id),
        name=backup_name,
        description="Automated compliance backup",
        force=True,
    )
    backup_id = str(_attr(created, "id", default=""))
    _save_rollback_snapshot(remediation, action_id, {
        "volume_id": str(vol.id),
        "created_backup_id": backup_id,
    })
    time.sleep(0.5)
    if backup_id:
        return True, f"SUCCESS: Created Cinder backup '{backup_name}' ({backup_id}) for volume '{vol.name or vol.id}'."
    return False, f"Verification failed: Cinder backup creation did not return a backup ID for volume '{vol.id}'."


def _apply_strip_sensitive_metadata(
    conn: Any, remediation: ComplianceRemediation, action_id: str, params: Dict[str, Any]
) -> Tuple[bool, str]:
    kind = str(params.get("target_kind") or "").lower()
    rid = remediation.resource_id

    if kind == "server":
        res = conn.compute.get_server(rid)
        meta = dict(_attr(res, "metadata", default={}) or {})
        hits = _find_sensitive_keys(meta)
        removed = {k: meta[k] for k in hits if k in meta}
        _save_rollback_snapshot(remediation, action_id, {"target_kind": kind, "resource_id": str(res.id), "removed_metadata": removed})
        if hits:
            conn.compute.delete_server_metadata(res.id, hits)
            time.sleep(0.5)
        updated = conn.compute.get_server(res.id)
        remaining = _find_sensitive_keys(_attr(updated, "metadata", default={}) or {})
    elif kind == "volume":
        res = conn.block_storage.get_volume(rid)
        meta = dict(_attr(res, "metadata", default={}) or {})
        hits = _find_sensitive_keys(meta)
        removed = {k: meta[k] for k in hits if k in meta}
        _save_rollback_snapshot(remediation, action_id, {"target_kind": kind, "resource_id": str(res.id), "removed_metadata": removed})
        if hits:
            conn.block_storage.delete_volume_metadata(res.id, hits)
            time.sleep(0.5)
        updated = conn.block_storage.get_volume(res.id)
        remaining = _find_sensitive_keys(_attr(updated, "metadata", default={}) or {})
    elif kind == "snapshot":
        res = conn.block_storage.get_snapshot(rid)
        meta = dict(_attr(res, "metadata", default={}) or {})
        hits = _find_sensitive_keys(meta)
        removed = {k: meta[k] for k in hits if k in meta}
        _save_rollback_snapshot(remediation, action_id, {"target_kind": kind, "resource_id": str(res.id), "removed_metadata": removed})
        if hits:
            conn.block_storage.delete_snapshot_metadata(res.id, hits)
            time.sleep(0.5)
        updated = conn.block_storage.get_snapshot(res.id)
        remaining = _find_sensitive_keys(_attr(updated, "metadata", default={}) or {})
    elif kind == "container":
        res = conn.object_store.get_container_metadata(rid)
        meta = dict(_attr(res, "metadata", default={}) or {})
        hits = _find_sensitive_keys(meta)
        removed = {k: meta[k] for k in hits if k in meta}
        _save_rollback_snapshot(remediation, action_id, {"target_kind": kind, "resource_id": str(rid), "removed_metadata": removed})
        if hits:
            conn.object_store.delete_container_metadata(rid, hits)
            time.sleep(0.5)
        updated = conn.object_store.get_container_metadata(rid)
        remaining = _find_sensitive_keys(_attr(updated, "metadata", default={}) or {})
    else:
        return False, f"Unsupported metadata cleanup target_kind '{kind}'."

    if not remaining:
        return True, f"SUCCESS: Removed {len(removed)} sensitive metadata key(s) from {kind} '{rid}' and verified clean."
    return False, f"Verification failed: Sensitive metadata key(s) remain on {kind} '{rid}': {', '.join(remaining)}."


def _filter_acl(acl_str: str, forbidden_tokens: set, forbid_wildcard_substr: bool = False) -> str:
    entries = [e.strip() for e in (acl_str or "").split(",") if e.strip()]
    kept = []
    for e in entries:
        if e in forbidden_tokens:
            continue
        if forbid_wildcard_substr and ("*" in e):
            continue
        kept.append(e)
    return ",".join(kept)


def _apply_harden_swift_container(
    conn: Any, remediation: ComplianceRemediation, action_id: str, params: Dict[str, Any]
) -> Tuple[bool, str]:
    cname = remediation.resource_id
    mode = str(params.get("mode", "")).strip()
    meta = conn.object_store.get_container_metadata(cname)

    prev_read = str(_attr(meta, "read_ACL", default="") or "")
    prev_write = str(_attr(meta, "write_ACL", default="") or "")
    prev_sync_to = str(_attr(meta, "sync_to", default="") or "")
    prev_sync_key = str(_attr(meta, "sync_key", default="") or "")
    prev_versions = str(_attr(meta, "versions_location", "history_location", default="") or "")

    _save_rollback_snapshot(remediation, action_id, {
        "container": cname,
        "mode": mode,
        "previous_read_ACL": prev_read,
        "previous_write_ACL": prev_write,
        "previous_sync_to": prev_sync_to,
        "previous_sync_key": prev_sync_key,
        "previous_versions_location": prev_versions,
    })

    updates: Dict[str, Any] = {}
    if mode == "acl_global":
        updates["read_ACL"] = _filter_acl(prev_read, {".r:*", "*:*", "*"})
        updates["write_ACL"] = _filter_acl(prev_write, {"*:*", "*"}, forbid_wildcard_substr=True)
    elif mode == "public_read":
        updates["read_ACL"] = _filter_acl(prev_read, {".r:*"})
    elif mode == "listing":
        updates["read_ACL"] = _filter_acl(prev_read, {".rlistings"})
    elif mode == "write_acl":
        updates["write_ACL"] = _filter_acl(prev_write, {"*:*", "*"}, forbid_wildcard_substr=True)
    elif mode == "disable_sync":
        updates["sync_to"] = ""
        updates["sync_key"] = ""
    elif mode == "enable_versioning":
        versions_container = prev_versions or f"{cname}_versions"
        try:
            conn.object_store.create_container(versions_container)
        except Exception:
            pass
        updates["versions_location"] = versions_container
    else:
        return False, f"Unsupported Swift container remediation mode '{mode}'."

    conn.object_store.set_container_metadata(cname, **updates)
    time.sleep(0.5)
    updated = conn.object_store.get_container_metadata(cname)
    new_read = str(_attr(updated, "read_ACL", default="") or "")
    new_write = str(_attr(updated, "write_ACL", default="") or "")
    new_sync = str(_attr(updated, "sync_to", default="") or "")
    new_vers = str(_attr(updated, "versions_location", "history_location", default="") or "")

    ok = False
    if mode == "acl_global":
        ok = ".r:*" not in new_read and "*:*" not in new_read and "*" not in new_write
    elif mode == "public_read":
        ok = ".r:*" not in new_read
    elif mode == "listing":
        ok = ".rlistings" not in new_read
    elif mode == "write_acl":
        ok = "*" not in new_write and "*:*" not in new_write
    elif mode == "disable_sync":
        ok = not bool(new_sync)
    elif mode == "enable_versioning":
        ok = bool(new_vers)

    if ok:
        return True, f"SUCCESS: Applied Swift '{mode}' hardening on container '{cname}' and verified state."
    return False, f"Verification failed on Swift container '{cname}' for mode '{mode}'."


def execute_openstack_remediation(
    db: Session,
    remediation: ComplianceRemediation,
    integration: ApiIntegration,
    applied_by: str = "system",
) -> Tuple[bool, str, Dict[str, Any]]:
    """Execute an approved OpenStack remediation via openstacksdk with closed-loop verification."""
    remediation.status = "APPLYING"
    remediation.applied_by = applied_by
    remediation.applied_at = datetime.now(timezone.utc)
    db.commit()

    action_id, params = _resolve_action(db, remediation)
    if not action_id:
        remediation.status = "FAILED"
        remediation.execution_log = (
            f"Unsupported automated OpenStack control '{remediation.control_id}'. Use guided CLI remediation."
        )
        db.commit()
        return False, remediation.execution_log, {"status": "FAILED"}

    try:
        with OpenStackManager(integration) as os_mgr:
            conn = os_mgr._get_connection()
            conn.authorize()

            if action_id == "openstack_lock_server":
                ok, msg = _apply_lock_server(conn, remediation, action_id)
            elif action_id == "openstack_set_image_protected":
                ok, msg = _apply_image_protected(conn, remediation, action_id, params)
            elif action_id == "openstack_set_image_visibility":
                ok, msg = _apply_image_visibility(conn, remediation, action_id, params)
            elif action_id == "openstack_revoke_sg_internet_rule":
                ok, msg = _apply_revoke_sg_rules(conn, remediation, action_id, params)
            elif action_id == "openstack_enable_port_security":
                ok, msg = _apply_enable_port_security(conn, remediation, action_id)
            elif action_id == "openstack_enable_subnet_dhcp":
                ok, msg = _apply_enable_subnet_dhcp(conn, remediation, action_id)
            elif action_id == "openstack_enable_network_admin_state":
                ok, msg = _apply_enable_network_admin_state(conn, remediation, action_id)
            elif action_id == "openstack_create_volume_backup":
                ok, msg = _apply_create_volume_backup(conn, remediation, action_id)
            elif action_id == "openstack_strip_sensitive_metadata":
                ok, msg = _apply_strip_sensitive_metadata(conn, remediation, action_id, params)
            elif action_id == "openstack_harden_swift_container":
                ok, msg = _apply_harden_swift_container(conn, remediation, action_id, params)
            else:
                ok, msg = False, f"Unsupported OpenStack action_id '{action_id}'."

        remediation.execution_log = msg
        if ok:
            remediation.status = "VERIFIED"
            remediation.verified_at = datetime.now(timezone.utc)
        else:
            remediation.status = "VERIFICATION_FAILED"
        db.commit()

        return ok, msg, {
            "status": remediation.status,
            "verified_at": remediation.verified_at.isoformat() if remediation.verified_at else None,
            "execution_log": remediation.execution_log,
        }
    except Exception as exc:
        remediation.status = "FAILED"
        remediation.execution_log = f"OpenStack SDK remediation error ({action_id}): {exc}"
        db.commit()
        return False, remediation.execution_log, {"status": "FAILED"}


def execute_openstack_rollback(
    db: Session,
    remediation: ComplianceRemediation,
    integration: ApiIntegration,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Revert an applied OpenStack remediation using the saved rollback_snapshot."""
    snap = (remediation.plan or {}).get("rollback_snapshot") or {}
    snap_action = snap.get("action_id")
    if not snap_action:
        return False, "No rollback snapshot configured for this OpenStack remediation record.", {}

    try:
        with OpenStackManager(integration) as os_mgr:
            conn = os_mgr._get_connection()
            conn.authorize()

            if snap_action == "openstack_lock_server":
                srv_id = snap["server_id"]
                if snap.get("previous_locked"):
                    conn.compute.lock_server(srv_id)
                else:
                    conn.compute.unlock_server(srv_id)
                msg = f"Rolled back instance '{srv_id}' locked state to {bool(snap.get('previous_locked'))}."

            elif snap_action == "openstack_set_image_protected":
                img_id = snap["image_id"]
                prev = bool(snap.get("previous_protected", False))
                conn.image.update_image(img_id, is_protected=prev)
                msg = f"Rolled back Glance image '{img_id}' is_protected={prev}."

            elif snap_action == "openstack_set_image_visibility":
                img_id = snap["image_id"]
                prev_vis = str(snap.get("previous_visibility", "public"))
                conn.image.update_image(img_id, visibility=prev_vis)
                msg = f"Rolled back Glance image '{img_id}' visibility='{prev_vis}'."

            elif snap_action == "openstack_revoke_sg_internet_rule":
                deleted_rules = snap.get("deleted_rules") or []
                recreated = 0
                for rule_spec in deleted_rules:
                    conn.network.create_security_group_rule(**rule_spec)
                    recreated += 1
                msg = (
                    f"Rolled back security group '{snap.get('security_group_id')}' by recreating "
                    f"{recreated} rule(s)."
                )

            elif snap_action == "openstack_enable_port_security":
                rid = snap["resource_id"]
                prev = bool(snap.get("previous_enabled", False))
                if snap.get("target_kind") == "network":
                    conn.network.update_network(rid, is_port_security_enabled=prev)
                else:
                    conn.network.update_port(rid, is_port_security_enabled=prev)
                msg = f"Rolled back Neutron {snap.get('target_kind', 'port')} '{rid}' port_security_enabled={prev}."

            elif snap_action == "openstack_enable_subnet_dhcp":
                sub_id = snap["subnet_id"]
                prev = bool(snap.get("previous_dhcp_enabled", False))
                conn.network.update_subnet(sub_id, is_dhcp_enabled=prev)
                msg = f"Rolled back Neutron subnet '{sub_id}' is_dhcp_enabled={prev}."

            elif snap_action == "openstack_enable_network_admin_state":
                net_id = snap["network_id"]
                prev = bool(snap.get("previous_admin_state_up", False))
                conn.network.update_network(net_id, is_admin_state_up=prev)
                msg = f"Rolled back Neutron network '{net_id}' is_admin_state_up={prev}."

            elif snap_action == "openstack_create_volume_backup":
                b_id = snap.get("created_backup_id")
                if b_id:
                    conn.block_storage.delete_backup(b_id, ignore_missing=True)
                    msg = f"Rolled back volume backup creation by deleting backup '{b_id}'."
                else:
                    msg = "No new backup had been created; nothing to delete."

            elif snap_action == "openstack_strip_sensitive_metadata":
                kind = snap.get("target_kind")
                rid = snap["resource_id"]
                removed = snap.get("removed_metadata") or {}
                if removed:
                    if kind == "server":
                        conn.compute.set_server_metadata(rid, **removed)
                    elif kind == "volume":
                        conn.block_storage.set_volume_metadata(rid, **removed)
                    elif kind == "snapshot":
                        conn.block_storage.set_snapshot_metadata(rid, **removed)
                    elif kind == "container":
                        conn.object_store.set_container_metadata(rid, **removed)
                msg = f"Rolled back {len(removed)} metadata key(s) on {kind} '{rid}'."

            elif snap_action == "openstack_harden_swift_container":
                cname = snap["container"]
                conn.object_store.set_container_metadata(
                    cname,
                    read_ACL=snap.get("previous_read_ACL", ""),
                    write_ACL=snap.get("previous_write_ACL", ""),
                    sync_to=snap.get("previous_sync_to", ""),
                    sync_key=snap.get("previous_sync_key", ""),
                    versions_location=snap.get("previous_versions_location", ""),
                )
                msg = f"Rolled back Swift container '{cname}' ACL/sync/versioning settings."

            else:
                return False, f"Unsupported OpenStack rollback action '{snap_action}'.", {}

        remediation.status = "ROLLED_BACK"
        remediation.execution_log = msg
        db.commit()
        return True, msg, {"status": "ROLLED_BACK"}
    except Exception as exc:
        return False, f"OpenStack rollback error ({snap_action}): {exc}", {}
