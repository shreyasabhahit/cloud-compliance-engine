"""
Native OpenStack compliance scanner using openstacksdk (zero Prowler CLI dependency).

Uses:
  - @register_check("check_id") plugin registry so target_frameworks filtering runs only needed checks
  - ThreadPoolExecutor concurrent inventory snapshot so Keystone/Nova/Neutron/Glance/Cinder
    are fetched once per scan instead of repeating API calls per rule
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set


CheckFunc = Callable[["OpenStackSnapshot"], List[Dict[str, Any]]]
CHECK_REGISTRY: Dict[str, CheckFunc] = {}


def register_check(check_id: str) -> Callable[[CheckFunc], CheckFunc]:
    """Decorator registering a native OpenStack compliance rule by check_id."""
    def _decorator(fn: CheckFunc) -> CheckFunc:
        CHECK_REGISTRY[check_id] = fn
        return fn
    return _decorator


@dataclass
class OpenStackSnapshot:
    region_name: str = "RegionOne"
    enabled_services: Set[str] = field(default_factory=set)
    servers: List[Any] = field(default_factory=list)
    keypairs: List[Any] = field(default_factory=list)
    networks: List[Any] = field(default_factory=list)
    subnets: List[Any] = field(default_factory=list)
    ports: List[Any] = field(default_factory=list)
    security_groups: List[Any] = field(default_factory=list)
    images: List[Any] = field(default_factory=list)
    image_members: Dict[str, List[Any]] = field(default_factory=dict)
    volumes: List[Any] = field(default_factory=list)
    snapshots: List[Any] = field(default_factory=list)
    backups: List[Any] = field(default_factory=list)
    users: List[Any] = field(default_factory=list)
    roles: Dict[str, str] = field(default_factory=dict)
    role_assignments: List[Any] = field(default_factory=list)
    endpoints: List[Any] = field(default_factory=list)
    services: Dict[str, str] = field(default_factory=dict)
    containers: List[Any] = field(default_factory=list)
    errors: Dict[str, str] = field(default_factory=dict)
    fetch_ms: int = 0


def _finding(
    check_id: str,
    status: str,
    resource_uid: str,
    resource_name: str,
    resource_type: str,
    detail: str,
) -> Dict[str, Any]:
    """Build a normalized finding compatible with evaluate_compliance, Findings UI, and RAG."""
    norm_status = "PASS" if str(status).upper() == "PASS" else "FAIL"
    uid = str(resource_uid or resource_name or "global")
    name = str(resource_name or uid)
    rtype = str(resource_type or "OpenStack::Resource")
    return {
        "check_id": check_id,
        "status_code": norm_status,
        "status_detail": detail,
        "resource_uid": uid,
        "resource_name": name,
        "resource_type": rtype,
        "resources": [{"uid": uid, "name": name, "type": rtype}],
    }


def _attr(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        val = obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)
        if val is not None:
            return val
    return default


def collect_openstack_snapshot(conn: Any, region_name: str = "RegionOne") -> OpenStackSnapshot:
    """Fetch Nova, Neutron, Glance, Cinder, Keystone (and Swift if enabled) concurrently once per scan."""
    t0 = time.perf_counter()
    conn.authorize()

    snap = OpenStackSnapshot(region_name=region_name or "RegionOne")
    try:
        svc_list = list(conn.identity.services())
        snap.services = {str(s.id): str(_attr(s, "name", "type", default=s.id)) for s in svc_list}
        snap.enabled_services = {
            str(_attr(s, "type", default="")).lower()
            for s in svc_list
            if _attr(s, "is_enabled", default=True)
        }
    except Exception as exc:
        snap.errors["identity.services"] = str(exc)

    def _fetch_compute() -> Dict[str, Any]:
        try:
            servers = list(conn.compute.servers(all_projects=True))
        except Exception:
            servers = list(conn.compute.servers())
        try:
            keypairs = list(conn.compute.keypairs())
        except Exception:
            keypairs = []
        return {"servers": servers, "keypairs": keypairs}

    def _fetch_network() -> Dict[str, Any]:
        return {
            "networks": list(conn.network.networks()),
            "subnets": list(conn.network.subnets()),
            "ports": list(conn.network.ports()),
            "security_groups": list(conn.network.security_groups()),
        }

    def _fetch_image() -> Dict[str, Any]:
        imgs = list(conn.image.images())
        members: Dict[str, List[Any]] = {}
        for img in imgs:
            if _attr(img, "visibility") == "shared":
                try:
                    members[str(img.id)] = list(conn.image.members(img.id))
                except Exception:
                    members[str(img.id)] = []
        return {"images": imgs, "image_members": members}

    def _fetch_block_storage() -> Dict[str, Any]:
        if snap.enabled_services and not ({"volumev3", "volumev2", "volume", "block-storage"} & snap.enabled_services):
            return {"volumes": [], "snapshots": [], "backups": []}
        try:
            vols = list(conn.block_storage.volumes(all_projects=True))
        except Exception:
            vols = list(conn.block_storage.volumes())
        try:
            snaps = list(conn.block_storage.snapshots(all_projects=True))
        except Exception:
            snaps = []
        try:
            backups = list(conn.block_storage.backups(all_projects=True))
        except Exception:
            backups = []
        return {"volumes": vols, "snapshots": snaps, "backups": backups}

    def _fetch_identity() -> Dict[str, Any]:
        users = list(conn.identity.users())
        roles = {str(r.id): str(r.name) for r in conn.identity.roles()}
        try:
            ras = list(conn.identity.role_assignments())
        except Exception:
            ras = []
        try:
            endpoints = list(conn.identity.endpoints())
        except Exception:
            endpoints = []
        return {"users": users, "roles": roles, "role_assignments": ras, "endpoints": endpoints}

    def _fetch_object_store() -> Dict[str, Any]:
        if "object-store" not in snap.enabled_services:
            return {"containers": []}
        return {"containers": list(conn.object_store.containers())}

    tasks = {
        "compute": _fetch_compute,
        "network": _fetch_network,
        "image": _fetch_image,
        "block_storage": _fetch_block_storage,
        "identity": _fetch_identity,
        "object_store": _fetch_object_store,
    }
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        futures = {name: pool.submit(fn) for name, fn in tasks.items()}
        for name, fut in futures.items():
            try:
                data = fut.result()
                for k, v in data.items():
                    setattr(snap, k, v)
            except Exception as exc:
                snap.errors[name] = str(exc)

    snap.fetch_ms = int((time.perf_counter() - t0) * 1000)
    return snap


def _is_internet_cidr(cidr: Optional[str]) -> bool:
    return (cidr or "").strip() in ("0.0.0.0/0", "::/0")


def _rule_covers_port(rule: Dict[str, Any], target_port: int) -> bool:
    proto = str(rule.get("protocol") or "").lower()
    if proto not in ("", "tcp", "6", "any"):
        return False
    pmin = rule.get("port_range_min")
    pmax = rule.get("port_range_max")
    if pmin is None and pmax is None:
        return True
    try:
        lo = int(pmin) if pmin is not None else 1
        hi = int(pmax) if pmax is not None else 65535
        return lo <= target_port <= hi
    except (TypeError, ValueError):
        return False


def _rule_allows_all_ports(rule: Dict[str, Any]) -> bool:
    proto = str(rule.get("protocol") or "").lower()
    pmin = rule.get("port_range_min")
    pmax = rule.get("port_range_max")
    if proto in ("", "any") and pmin is None and pmax is None:
        return True
    return pmin == 1 and pmax == 65535


# ==========================================
# NEUTRON (NETWORK) CHECKS
# ==========================================

@register_check("networking_admin_state_down")
def check_networking_admin_state_down(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for net in snap.networks:
        up = bool(_attr(net, "is_admin_state_up", "admin_state_up", default=True))
        name = _attr(net, "name", "id")
        out.append(_finding(
            "networking_admin_state_down",
            "PASS" if up else "FAIL",
            net.id,
            name,
            "OpenStack::Neutron::Network",
            f"Network '{name}' admin_state_up={up}.",
        ))
    return out


@register_check("networking_port_security_disabled")
def check_networking_port_security_disabled(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for net in snap.networks:
        enabled = _as_bool(_attr(net, "is_port_security_enabled", "port_security_enabled", default=True))
        name = _attr(net, "name", "id")
        out.append(_finding(
            "networking_port_security_disabled",
            "PASS" if enabled else "FAIL",
            net.id,
            name,
            "OpenStack::Neutron::Network",
            f"Network '{name}' port_security_enabled={enabled}.",
        ))
    for port in snap.ports:
        enabled = _as_bool(_attr(port, "is_port_security_enabled", "port_security_enabled", default=True))
        name = _attr(port, "name", default="") or f"port-{str(port.id)[:8]}"
        out.append(_finding(
            "networking_port_security_disabled",
            "PASS" if enabled else "FAIL",
            port.id,
            name,
            "OpenStack::Neutron::Port",
            f"Port '{name}' port_security_enabled={enabled}.",
        ))
    return out


@register_check("networking_security_group_allows_all_egress")
def check_networking_sg_all_egress(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for sg in snap.security_groups:
        rules = _attr(sg, "security_group_rules", default=[]) or []
        bad = [
            r for r in rules
            if str(r.get("direction", "")).lower() == "egress"
            and _is_internet_cidr(r.get("remote_ip_prefix"))
            and _rule_allows_all_ports(r)
        ]
        name = _attr(sg, "name", "id")
        out.append(_finding(
            "networking_security_group_allows_all_egress",
            "FAIL" if bad else "PASS",
            sg.id,
            name,
            "OpenStack::Neutron::SecurityGroup",
            f"Security group '{name}' has {len(bad)} unrestricted all-egress rule(s) to internet."
            if bad else f"Security group '{name}' restricts unrestricted internet egress.",
        ))
    return out


@register_check("networking_security_group_allows_all_ingress_from_internet")
def check_networking_sg_all_ingress(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for sg in snap.security_groups:
        rules = _attr(sg, "security_group_rules", default=[]) or []
        bad = [
            r for r in rules
            if str(r.get("direction", "")).lower() == "ingress"
            and _is_internet_cidr(r.get("remote_ip_prefix"))
            and _rule_allows_all_ports(r)
        ]
        name = _attr(sg, "name", "id")
        out.append(_finding(
            "networking_security_group_allows_all_ingress_from_internet",
            "FAIL" if bad else "PASS",
            sg.id,
            name,
            "OpenStack::Neutron::SecurityGroup",
            f"Security group '{name}' allows all ingress traffic from internet (0.0.0.0/0 or ::/0)."
            if bad else f"Security group '{name}' does not allow unrestricted all-port ingress from internet.",
        ))
    return out


@register_check("networking_security_group_allows_rdp_from_internet")
def check_networking_sg_rdp(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for sg in snap.security_groups:
        rules = _attr(sg, "security_group_rules", default=[]) or []
        bad = [
            r for r in rules
            if str(r.get("direction", "")).lower() == "ingress"
            and _is_internet_cidr(r.get("remote_ip_prefix"))
            and _rule_covers_port(r, 3389)
        ]
        name = _attr(sg, "name", "id")
        out.append(_finding(
            "networking_security_group_allows_rdp_from_internet",
            "FAIL" if bad else "PASS",
            sg.id,
            name,
            "OpenStack::Neutron::SecurityGroup",
            f"Security group '{name}' exposes RDP port 3389 to internet."
            if bad else f"Security group '{name}' blocks RDP port 3389 from internet.",
        ))
    return out


@register_check("networking_security_group_allows_ssh_from_internet")
def check_networking_sg_ssh(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for sg in snap.security_groups:
        rules = _attr(sg, "security_group_rules", default=[]) or []
        bad = [
            r for r in rules
            if str(r.get("direction", "")).lower() == "ingress"
            and _is_internet_cidr(r.get("remote_ip_prefix"))
            and _rule_covers_port(r, 22)
        ]
        name = _attr(sg, "name", "id")
        out.append(_finding(
            "networking_security_group_allows_ssh_from_internet",
            "FAIL" if bad else "PASS",
            sg.id,
            name,
            "OpenStack::Neutron::SecurityGroup",
            f"Security group '{name}' exposes SSH port 22 to internet."
            if bad else f"Security group '{name}' blocks SSH port 22 from internet.",
        ))
    return out


@register_check("networking_subnet_dhcp_disabled")
def check_networking_subnet_dhcp_disabled(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for sub in snap.subnets:
        dhcp_enabled = _as_bool(_attr(sub, "is_dhcp_enabled", "enable_dhcp", default=False))
        name = _attr(sub, "name", "id")
        out.append(_finding(
            "networking_subnet_dhcp_disabled",
            "PASS" if dhcp_enabled else "FAIL",
            sub.id,
            name,
            "OpenStack::Neutron::Subnet",
            f"Subnet '{name}' has DHCP enabled."
            if dhcp_enabled else f"Subnet '{name}' has DHCP disabled.",
        ))
    return out


# ==========================================
# KEYSTONE (IDENTITY) CHECKS
# ==========================================

@register_check("identity_admin_role_least_privilege")
def check_identity_admin_role_least_privilege(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    admin_role_ids = {rid for rid, rname in snap.roles.items() if "admin" in rname.lower()}
    user_admin_projects: Dict[str, Set[str]] = {}
    for ra in snap.role_assignments:
        role_id = str((_attr(ra, "role") or {}).get("id") or "")
        user_id = str((_attr(ra, "user") or {}).get("id") or "")
        if not user_id or role_id not in admin_role_ids:
            continue
        proj_id = str(((_attr(ra, "scope") or {}).get("project") or {}).get("id") or "domain")
        user_admin_projects.setdefault(user_id, set()).add(proj_id)

    out = []
    for user in snap.users:
        uname = _attr(user, "name", "id")
        projs = user_admin_projects.get(str(user.id), set())
        is_breakglass = uname.lower() == "admin" and len(projs) <= 1
        fail = bool(projs) and not is_breakglass
        out.append(_finding(
            "identity_admin_role_least_privilege",
            "FAIL" if fail else "PASS",
            user.id,
            uname,
            "OpenStack::Keystone::User",
            f"User '{uname}' holds admin-level role across {len(projs)} project(s)."
            if fail else f"User '{uname}' satisfies least-privilege admin assignment.",
        ))
    return out


@register_check("identity_endpoints_https_enabled")
def check_identity_endpoints_https_enabled(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for ep in snap.endpoints:
        url = str(_attr(ep, "url", default="")).strip()
        iface = str(_attr(ep, "interface", default="public"))
        svc = snap.services.get(str(_attr(ep, "service_id", default="")), "service")
        is_https = url.lower().startswith("https://")
        label = f"{svc} ({iface})"
        out.append(_finding(
            "identity_endpoints_https_enabled",
            "PASS" if is_https else "FAIL",
            ep.id,
            label,
            "OpenStack::Keystone::Endpoint",
            f"Endpoint {label} uses {'HTTPS' if is_https else 'insecure HTTP'}: {url}",
        ))
    return out


@register_check("identity_users_active_status")
def check_identity_users_active_status(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for user in snap.users:
        enabled = bool(_attr(user, "is_enabled", "enabled", default=False))
        uname = _attr(user, "name", "id")
        out.append(_finding(
            "identity_users_active_status",
            "PASS" if enabled else "FAIL",
            user.id,
            uname,
            "OpenStack::Keystone::User",
            f"Keystone user '{uname}' is {'active (enabled)' if enabled else 'disabled/inactive'}.",
        ))
    return out


# ==========================================
# SHARED METADATA & ATTRIBUTE HELPERS
# ==========================================

_SENSITIVE_META_KEYS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "access_key", "credential", "ssh_key", "passphrase",
)


def _as_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return bool(val)


def _find_sensitive_keys(metadata: Any) -> List[str]:
    if not isinstance(metadata, dict):
        return []
    hits = []
    for k, v in metadata.items():
        kl = str(k).lower()
        if any(p in kl for p in _SENSITIVE_META_KEYS) or "-----begin " in str(v or "").lower():
            hits.append(str(k))
    return hits


def _img_prop(img: Any, key: str) -> Any:
    val = _attr(img, key)
    if val is not None:
        return val
    props = _attr(img, "properties", default={}) or {}
    return props.get(key) if isinstance(props, dict) else None


def _server_floating_ips(srv: Any) -> List[str]:
    addrs = _attr(srv, "addresses", default={}) or {}
    ips: List[str] = []
    if isinstance(addrs, dict):
        for net_addrs in addrs.values():
            for a in net_addrs or []:
                if isinstance(a, dict) and a.get("OS-EXT-IPS:type") == "floating":
                    ips.append(str(a.get("addr")))
    return ips


# ==========================================
# NOVA (COMPUTE) CHECKS
# ==========================================

@register_check("compute_instance_config_drive_enabled")
def check_compute_config_drive(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        enabled = _as_bool(_attr(srv, "has_config_drive", "config_drive", default=False))
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_config_drive_enabled",
            "PASS" if enabled else "FAIL",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' config_drive enabled={enabled}.",
        ))
    return out


@register_check("compute_instance_isolated_private_network")
def check_compute_isolated_private_network(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    ext_net_names = {
        str(_attr(n, "name", default=""))
        for n in snap.networks
        if _as_bool(_attr(n, "is_router_external", "router:external", default=False))
    }
    out = []
    for srv in snap.servers:
        addrs = _attr(srv, "addresses", default={}) or {}
        floating = _server_floating_ips(srv)
        attached_ext = [n for n in (addrs.keys() if isinstance(addrs, dict) else []) if n in ext_net_names]
        exposed = bool(floating or attached_ext)
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_isolated_private_network",
            "FAIL" if exposed else "PASS",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' has external/floating exposure (floating={floating}, ext_nets={attached_ext})."
            if exposed else f"Instance '{name}' is attached only to isolated private network(s).",
        ))
    return out


@register_check("compute_instance_key_based_authentication")
def check_compute_key_based_auth(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        key_name = str(_attr(srv, "key_name", default="") or "").strip()
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_key_based_authentication",
            "PASS" if key_name else "FAIL",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' uses SSH keypair '{key_name}'."
            if key_name else f"Instance '{name}' has no Nova SSH key_name configured.",
        ))
    return out


@register_check("compute_instance_locked_status_enabled")
def check_compute_locked_status(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        locked = _as_bool(_attr(srv, "is_locked", "locked", default=False))
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_locked_status_enabled",
            "PASS" if locked else "FAIL",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' locked={locked}.",
        ))
    return out


@register_check("compute_instance_metadata_sensitive_data")
def check_compute_metadata_sensitive(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        hits = _find_sensitive_keys(_attr(srv, "metadata", default={}))
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_metadata_sensitive_data",
            "FAIL" if hits else "PASS",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' exposes sensitive metadata key(s): {', '.join(hits)}."
            if hits else f"Instance '{name}' metadata contains no sensitive keys.",
        ))
    return out


@register_check("compute_instance_public_ip_exposed")
def check_compute_public_ip(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        floating = _server_floating_ips(srv)
        name = _attr(srv, "name", "id")
        out.append(_finding(
            "compute_instance_public_ip_exposed",
            "FAIL" if floating else "PASS",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' exposes floating/public IP(s): {', '.join(floating)}."
            if floating else f"Instance '{name}' has no floating/public IP attached.",
        ))
    return out


@register_check("compute_instance_security_groups_attached")
def check_compute_security_groups(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        sgs = _attr(srv, "security_groups", default=[]) or []
        name = _attr(srv, "name", "id")
        sg_names = [str(s.get("name", s)) if isinstance(s, dict) else str(s) for s in sgs]
        out.append(_finding(
            "compute_instance_security_groups_attached",
            "PASS" if sgs else "FAIL",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            f"Instance '{name}' has security group(s): {', '.join(sg_names)}."
            if sgs else f"Instance '{name}' has no security groups attached.",
        ))
    return out


@register_check("compute_instance_trusted_image_certificates")
def check_compute_trusted_image_certs(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for srv in snap.servers:
        name = _attr(srv, "name", "id")
        trusted_certs = _attr(srv, "trusted_image_certificates", default=[]) or []
        has_cert = bool(trusted_certs)
        detail = (
            f"Instance '{name}' uses trusted image certificates: {', '.join(str(c) for c in trusted_certs)}."
            if has_cert else f"Instance '{name}' does not use trusted image certificates."
        )
        out.append(_finding(
            "compute_instance_trusted_image_certificates",
            "PASS" if has_cert else "FAIL",
            srv.id,
            name,
            "OpenStack::Nova::Server",
            detail,
        ))
    return out


# ==========================================
# GLANCE (IMAGE) CHECKS
# ==========================================

@register_check("image_hw_mem_encryption_enabled")
def check_image_hw_mem_encryption(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        enabled = _as_bool(_img_prop(img, "hw_mem_encryption"))
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_hw_mem_encryption_enabled",
            "PASS" if enabled else "FAIL",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' hw_mem_encryption={enabled}.",
        ))
    return out


@register_check("image_not_publicly_visible")
def check_image_not_public(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        vis = str(_attr(img, "visibility", default="private")).lower()
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_not_publicly_visible",
            "FAIL" if vis == "public" else "PASS",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' visibility='{vis}'.",
        ))
    return out


@register_check("image_not_shared_with_multiple_projects")
def check_image_not_multi_shared(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        vis = str(_attr(img, "visibility", default="private")).lower()
        members = snap.image_members.get(str(img.id), [])
        accepted = sum(1 for m in members if str(_attr(m, "status", default="accepted")).lower() == "accepted")
        multi_shared = vis == "shared" and accepted > 5
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_not_shared_with_multiple_projects",
            "FAIL" if multi_shared else "PASS",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' visibility='{vis}' accepted members={accepted}.",
        ))
    return out


@register_check("image_protected_status_enabled")
def check_image_protected(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        prot = _as_bool(_attr(img, "is_protected", "protected", default=False))
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_protected_status_enabled",
            "PASS" if prot else "FAIL",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' protected={prot}.",
        ))
    return out


@register_check("image_secure_boot_enabled")
def check_image_secure_boot(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        sec_boot = str(_img_prop(img, "os_secure_boot") or "").strip().lower()
        enabled = sec_boot == "required"
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_secure_boot_enabled",
            "PASS" if enabled else "FAIL",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' os_secure_boot='{sec_boot or 'unset'}'.",
        ))
    return out


@register_check("image_signature_verification_enabled")
def check_image_signature(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for img in snap.images:
        has_sig = all([
            _img_prop(img, "img_signature"),
            _img_prop(img, "img_signature_hash_method"),
            _img_prop(img, "img_signature_key_type"),
            _img_prop(img, "img_signature_certificate_uuid"),
        ])
        name = _attr(img, "name", "id")
        out.append(_finding(
            "image_signature_verification_enabled",
            "PASS" if has_sig else "FAIL",
            img.id,
            name,
            "OpenStack::Glance::Image",
            f"Image '{name}' signature verification properties configured={has_sig}.",
        ))
    return out


# ==========================================
# CINDER (BLOCK STORAGE) CHECKS
# ==========================================

@register_check("blockstorage_snapshot_metadata_sensitive_data")
def check_cinder_snapshot_metadata(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if not snap.snapshots:
        return [_finding(
            "blockstorage_snapshot_metadata_sensitive_data",
            "PASS",
            "cinder-snapshots-empty",
            "Cinder Snapshots",
            "OpenStack::Cinder::Snapshot",
            "No Cinder snapshots exist in the environment.",
        )]
    out = []
    for s in snap.snapshots:
        hits = _find_sensitive_keys(_attr(s, "metadata", default={}))
        name = _attr(s, "name", default="") or str(s.id)
        out.append(_finding(
            "blockstorage_snapshot_metadata_sensitive_data",
            "FAIL" if hits else "PASS",
            s.id,
            name,
            "OpenStack::Cinder::Snapshot",
            f"Snapshot '{name}' exposes sensitive metadata key(s): {', '.join(hits)}."
            if hits else f"Snapshot '{name}' metadata contains no sensitive keys.",
        ))
    return out


@register_check("blockstorage_snapshot_not_orphaned")
def check_cinder_snapshot_not_orphaned(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if not snap.snapshots:
        return [_finding(
            "blockstorage_snapshot_not_orphaned",
            "PASS",
            "cinder-snapshots-empty",
            "Cinder Snapshots",
            "OpenStack::Cinder::Snapshot",
            "No orphaned Cinder snapshots exist (0 snapshots found).",
        )]
    vol_ids = {str(v.id) for v in snap.volumes}
    out = []
    for s in snap.snapshots:
        vid = str(_attr(s, "volume_id", default="") or "")
        orphaned = not vid or vid not in vol_ids
        name = _attr(s, "name", default="") or str(s.id)
        out.append(_finding(
            "blockstorage_snapshot_not_orphaned",
            "FAIL" if orphaned else "PASS",
            s.id,
            name,
            "OpenStack::Cinder::Snapshot",
            f"Snapshot '{name}' source volume '{vid}' no longer exists (orphaned)."
            if orphaned else f"Snapshot '{name}' is linked to active volume '{vid}'.",
        ))
    return out


@register_check("blockstorage_volume_backup_exists")
def check_cinder_volume_backup_exists(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    backed_vol_ids = {str(_attr(b, "volume_id", default="")) for b in snap.backups if _attr(b, "volume_id")}
    out = []
    for v in snap.volumes:
        has_backup = str(v.id) in backed_vol_ids
        name = _attr(v, "name", default="") or str(v.id)
        out.append(_finding(
            "blockstorage_volume_backup_exists",
            "PASS" if has_backup else "FAIL",
            v.id,
            name,
            "OpenStack::Cinder::Volume",
            f"Volume '{name}' has Cinder backup coverage={has_backup}.",
        ))
    return out


@register_check("blockstorage_volume_encryption_enabled")
def check_cinder_volume_encrypted(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for v in snap.volumes:
        enc = _as_bool(_attr(v, "is_encrypted", "encrypted", default=False))
        name = _attr(v, "name", default="") or str(v.id)
        out.append(_finding(
            "blockstorage_volume_encryption_enabled",
            "PASS" if enc else "FAIL",
            v.id,
            name,
            "OpenStack::Cinder::Volume",
            f"Volume '{name}' encrypted={enc}.",
        ))
    return out


@register_check("blockstorage_volume_metadata_sensitive_data")
def check_cinder_volume_metadata(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for v in snap.volumes:
        hits = _find_sensitive_keys(_attr(v, "metadata", default={}))
        name = _attr(v, "name", default="") or str(v.id)
        out.append(_finding(
            "blockstorage_volume_metadata_sensitive_data",
            "FAIL" if hits else "PASS",
            v.id,
            name,
            "OpenStack::Cinder::Volume",
            f"Volume '{name}' exposes sensitive metadata key(s): {', '.join(hits)}."
            if hits else f"Volume '{name}' metadata contains no sensitive keys.",
        ))
    return out


@register_check("blockstorage_volume_multiattach_disabled")
def check_cinder_volume_multiattach(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for v in snap.volumes:
        multi = _as_bool(_attr(v, "is_multiattach", "multiattach", default=False))
        name = _attr(v, "name", default="") or str(v.id)
        out.append(_finding(
            "blockstorage_volume_multiattach_disabled",
            "FAIL" if multi else "PASS",
            v.id,
            name,
            "OpenStack::Cinder::Volume",
            f"Volume '{name}' multiattach={multi}.",
        ))
    return out


@register_check("blockstorage_volume_not_unattached")
def check_cinder_volume_not_unattached(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    out = []
    for v in snap.volumes:
        attachments = _attr(v, "attachments", default=[]) or []
        status = str(_attr(v, "status", default="")).lower()
        is_ok = bool(attachments) or status != "available"
        name = _attr(v, "name", default="") or str(v.id)
        out.append(_finding(
            "blockstorage_volume_not_unattached",
            "PASS" if is_ok else "FAIL",
            v.id,
            name,
            "OpenStack::Cinder::Volume",
            f"Volume '{name}' status='{status}', attachments={len(attachments)}.",
        ))
    return out


# ==========================================
# SWIFT (OBJECT STORAGE) CHECKS (active when object-store is deployed)
# ==========================================

def _swift_acl(container: Any, field_name: str) -> str:
    return str(_attr(container, field_name, default="") or "")


@register_check("objectstorage_container_acl_not_globally_shared")
def check_swift_acl_not_global(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        r_acl = _swift_acl(c, "read_ACL")
        w_acl = _swift_acl(c, "write_ACL")
        bad = ".r:*" in r_acl or "*:*" in r_acl or "*" in w_acl
        out.append(_finding(
            "objectstorage_container_acl_not_globally_shared",
            "FAIL" if bad else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' read_ACL='{r_acl}', write_ACL='{w_acl}'.",
        ))
    return out


@register_check("objectstorage_container_listing_disabled")
def check_swift_listing_disabled(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        r_acl = _swift_acl(c, "read_ACL")
        bad = ".rlistings" in r_acl
        out.append(_finding(
            "objectstorage_container_listing_disabled",
            "FAIL" if bad else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' .rlistings enabled={bad}.",
        ))
    return out


@register_check("objectstorage_container_metadata_sensitive_data")
def check_swift_metadata_sensitive(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        hits = _find_sensitive_keys(_attr(c, "metadata", default={}))
        out.append(_finding(
            "objectstorage_container_metadata_sensitive_data",
            "FAIL" if hits else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' sensitive metadata keys={hits or 'none'}.",
        ))
    return out


@register_check("objectstorage_container_public_read_acl_disabled")
def check_swift_public_read(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        r_acl = _swift_acl(c, "read_ACL")
        bad = ".r:*" in r_acl
        out.append(_finding(
            "objectstorage_container_public_read_acl_disabled",
            "FAIL" if bad else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' public read ACL (.r:*) enabled={bad}.",
        ))
    return out


@register_check("objectstorage_container_sync_not_enabled")
def check_swift_sync_disabled(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        sync_to = _attr(c, "sync_to", default="")
        bad = bool(sync_to)
        out.append(_finding(
            "objectstorage_container_sync_not_enabled",
            "FAIL" if bad else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' sync_to='{sync_to or 'disabled'}'.",
        ))
    return out


@register_check("objectstorage_container_versioning_enabled")
def check_swift_versioning(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        versions_loc = _attr(c, "versions_location", "history_location", default="")
        ok = bool(versions_loc)
        out.append(_finding(
            "objectstorage_container_versioning_enabled",
            "PASS" if ok else "FAIL",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' versioning={'enabled' if ok else 'disabled'}.",
        ))
    return out


@register_check("objectstorage_container_write_acl_restricted")
def check_swift_write_acl(snap: OpenStackSnapshot) -> List[Dict[str, Any]]:
    if "object-store" not in snap.enabled_services:
        return []
    out = []
    for c in snap.containers:
        cname = _attr(c, "name", "id")
        w_acl = _swift_acl(c, "write_ACL")
        bad = "*" in w_acl or "*:*" in w_acl
        out.append(_finding(
            "objectstorage_container_write_acl_restricted",
            "FAIL" if bad else "PASS",
            cname,
            cname,
            "OpenStack::Swift::Container",
            f"Container '{cname}' write_ACL='{w_acl or 'restricted'}'.",
        ))
    return out


def extract_required_check_ids(frameworks: Iterable[Dict[str, Any]]) -> Set[str]:
    """Collect the unique check_ids needed for the user's selected compliance frameworks."""
    needed: Set[str] = set()
    for fw in frameworks or []:
        for req in fw.get("requirements", []):
            for cid in req.get("check_ids", []):
                if cid:
                    needed.add(str(cid))
    return needed


def run_openstack_checks(
    conn: Any,
    frameworks: Optional[Iterable[Dict[str, Any]]] = None,
    region_name: str = "RegionOne",
) -> Dict[str, Any]:
    """
    Collect one concurrent OpenStack inventory snapshot and run only checks registered
    for the user's selected frameworks (or all registered checks if frameworks is None).
    """
    snap = collect_openstack_snapshot(conn, region_name=region_name)
    required_ids = extract_required_check_ids(frameworks) if frameworks is not None else set(CHECK_REGISTRY.keys())
    checks_to_run = [cid for cid in sorted(required_ids) if cid in CHECK_REGISTRY]

    findings: List[Dict[str, Any]] = []
    for cid in checks_to_run:
        try:
            findings.extend(CHECK_REGISTRY[cid](snap))
        except Exception as exc:
            snap.errors[f"check:{cid}"] = str(exc)

    return {
        "findings": findings,
        "snapshot_ms": snap.fetch_ms,
        "checks_executed": checks_to_run,
        "missing_check_ids": sorted(required_ids - set(CHECK_REGISTRY.keys())),
        "enabled_services": sorted(snap.enabled_services),
        "errors": snap.errors,
    }
