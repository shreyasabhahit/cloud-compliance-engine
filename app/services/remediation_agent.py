import json
import re
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import httpx
from app.config import settings
from app.db.models import KBEntry
from app.routers.compliance import is_guided_remediation
from app.services.observability import (
    extract_usage_details,
    observe_span,
    safe_update_obs,
    trace_context_attrs,
)


AUTOMATED_ACTION_IDS = {
    "set_vm_config_field",
    "set_vm_extra_config",
    "set_host_advanced_option",
    "manage_host_service",
    "set_vswitch_security_policy",
    "set_vcenter_advanced_option",
    "set_dvs_security_policy",
    "set_dvs_portgroup_policy",
    "set_dvs_discovery_protocol",
    "openstack_lock_server",
    "openstack_set_image_protected",
    "openstack_set_image_visibility",
    "openstack_revoke_sg_internet_rule",
    "openstack_enable_port_security",
    "openstack_enable_subnet_dhcp",
    "openstack_enable_network_admin_state",
    "openstack_create_volume_backup",
    "openstack_strip_sensitive_metadata",
    "openstack_harden_swift_container",
}


def _is_openstack_finding(finding: Dict[str, Any], kb_entry: Optional[KBEntry]) -> bool:
    if (finding.get("provider_name") or "").lower() == "openstack":
        return True
    if kb_entry and (kb_entry.provider or "").lower() == "openstack":
        return True
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    return rule_id.startswith((
        "blockstorage_", "compute_instance_", "image_", "networking_", "objectstorage_", "identity_"
    ))


def _check_is_guided(finding: Dict[str, Any], kb_entry: Optional[KBEntry]) -> bool:
    """Determines consistently whether a remediation must be guided vs automated."""
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    action_id = kb_entry.execution.get("action_id") if (kb_entry and kb_entry.execution) else ""
    if action_id in AUTOMATED_ACTION_IDS:
        return False
    if action_id == "manual_guidance" or finding.get("remediation_mode") == "guided":
        return True
    return is_guided_remediation(
        rule_id,
        finding.get("setting_location", ""),
        finding.get("config_param", ""),
        finding.get("target_type", ""),
        provider_name=finding.get("provider_name", ""),
    )


def _build_llm_request(
    messages: List[Dict[str, Any]],
    temperature: float,
    max_tokens: int,
    stream: bool,
    tools: Optional[List[Dict[str, Any]]] = None,
    tool_choice: Optional[str] = None,
) -> tuple[str, Dict[str, str], Dict[str, Any]]:
    """Builds the OpenAI-compatible chat completion URL, headers, and payload."""
    payload: Dict[str, Any] = {
        "model": settings.LLM_MODEL_NAME,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": stream,
    }
    if settings.LLM_REASONING_EFFORT:
        payload["reasoning_effort"] = settings.LLM_REASONING_EFFORT
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = tool_choice or "auto"

    url = f"{settings.LLM_BASE_URL.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if settings.LLM_API_KEY and settings.LLM_API_KEY != "EMPTY":
        headers["Authorization"] = f"Bearer {settings.LLM_API_KEY}"

    return url, headers, payload


def _clean_json_response(raw_text: str) -> Dict[str, Any]:
    """
    Extracts and parses JSON from raw LLM output, handling markdown code fences
    (e.g. ```json ... ```) and leading/trailing whitespace.
    """
    cleaned = raw_text.strip()
    match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned)
    if match:
        cleaned = match.group(1).strip()
    else:
        # Extract between first { and last } if no fences
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1].strip()

    try:
        return json.loads(cleaned, strict=False)
    except Exception:
        # Fallback to fixing raw unescaped newlines in JSON strings
        try:
            fixed = re.sub(
                r'(?<=: ")(.*?)(?=",?\s*(?:\n|\r|\}))',
                lambda m: m.group(0).replace('\n', '\\n').replace('\r', '\\r'),
                cleaned,
                flags=re.DOTALL,
            )
            return json.loads(fixed, strict=False)
        except Exception:
            pass

        # Fallback to loose AST parsing
        try:
            import ast
            return ast.literal_eval(cleaned)
        except Exception:
            return json.loads(cleaned)


def _build_openstack_scripts(
    action_id: str,
    params: Dict[str, Any],
    resource_id: str,
    resource_name: str,
    resource_type: str,
) -> tuple[str, str, str]:
    """Build openstacksdk Python, OpenStack CLI, and rollback snippets for OpenStack actions."""
    rid = resource_id or resource_name
    if action_id == "openstack_lock_server":
        return (
            f"# openstacksdk: Lock Nova instance '{resource_name}'\nconn.compute.lock_server('{rid}')",
            f"openstack server lock {rid}",
            f"# Unlock instance if needed\nconn.compute.unlock_server('{rid}')\n# CLI: openstack server unlock {rid}",
        )
    if action_id == "openstack_set_image_protected":
        return (
            f"# openstacksdk: Enable Glance image protection on '{resource_name}'\nconn.image.update_image('{rid}', is_protected=True)",
            f"openstack image set --protected {rid}",
            f"# Revert image protection\nconn.image.update_image('{rid}', is_protected=False)\n# CLI: openstack image set --unprotected {rid}",
        )
    if action_id == "openstack_set_image_visibility":
        vis = params.get("visibility", "private")
        return (
            f"# openstacksdk: Restrict Glance image '{resource_name}' visibility to '{vis}'\nconn.image.update_image('{rid}', visibility='{vis}')",
            f"openstack image set --{vis} {rid}",
            f"# Restore prior image visibility (captured in rollback snapshot)\nconn.image.update_image('{rid}', visibility='public')\n# CLI: openstack image set --public {rid}",
        )
    if action_id == "openstack_revoke_sg_internet_rule":
        mode = params.get("mode", "ssh")
        port_note = f"port {params['port']}" if params.get("port") else mode
        return (
            f"# openstacksdk: Revoke '{mode}' internet rules ({port_note}) on SG '{resource_name}'\n"
            f"sg = conn.network.get_security_group('{rid}')\n"
            f"for r in sg.security_group_rules:\n"
            f"    if r.get('remote_ip_prefix') in ('0.0.0.0/0', '::/0'):\n"
            f"        conn.network.delete_security_group_rule(r['id'])",
            f"openstack security group rule list {rid} --long\n# Delete matching 0.0.0.0/0 or ::/0 ({port_note}) rule(s):\nopenstack security group rule delete <RULE_ID>",
            f"# Recreate deleted rule(s) via saved rollback_snapshot\nconn.network.create_security_group_rule(security_group_id='{rid}', ...)",
        )
    if action_id == "openstack_enable_port_security":
        is_net = "network" in (resource_type or "").lower() and "port" not in (resource_type or "").lower()
        sdk_call = "update_network" if is_net else "update_port"
        cli_res = "network" if is_net else "port"
        return (
            f"# openstacksdk: Enable Neutron port security on {cli_res} '{resource_name}'\nconn.network.{sdk_call}('{rid}', is_port_security_enabled=True)",
            f"openstack {cli_res} set --enable-port-security {rid}",
            f"# Revert port security\nconn.network.{sdk_call}('{rid}', is_port_security_enabled=False)\n# CLI: openstack {cli_res} set --disable-port-security {rid}",
        )
    if action_id == "openstack_enable_subnet_dhcp":
        return (
            f"# openstacksdk: Enable DHCP on Neutron subnet '{resource_name}'\nconn.network.update_subnet('{rid}', is_dhcp_enabled=True)",
            f"openstack subnet set --dhcp {rid}",
            f"# Revert subnet DHCP setting\nconn.network.update_subnet('{rid}', is_dhcp_enabled=False)\n# CLI: openstack subnet set --no-dhcp {rid}",
        )
    if action_id == "openstack_enable_network_admin_state":
        return (
            f"# openstacksdk: Enable admin_state_up on Neutron network '{resource_name}'\nconn.network.update_network('{rid}', is_admin_state_up=True)",
            f"openstack network set --enable {rid}",
            f"# Revert network admin_state_up\nconn.network.update_network('{rid}', is_admin_state_up=False)\n# CLI: openstack network set --disable {rid}",
        )
    if action_id == "openstack_create_volume_backup":
        return (
            f"# openstacksdk: Create live Cinder backup for volume '{resource_name}'\nconn.block_storage.create_backup(volume_id='{rid}', name='compliance-backup-{rid[:8]}', force=True)",
            f"openstack volume backup create --force --name compliance-backup-{rid[:8]} {rid}",
            f"# Delete backup created by remediation (using snapshot backup ID)\nconn.block_storage.delete_backup('<backup_id>', ignore_missing=True)\n# CLI: openstack volume backup delete <backup_id>",
        )
    if action_id == "openstack_strip_sensitive_metadata":
        kind = params.get("target_kind", "server")
        sdk_map = {
            "server": (f"conn.compute.delete_server_metadata('{rid}', sensitive_keys)", f"openstack server unset --property <sensitive_key> {rid}"),
            "volume": (f"conn.block_storage.delete_volume_metadata('{rid}', sensitive_keys)", f"openstack volume unset --property <sensitive_key> {rid}"),
            "snapshot": (f"conn.block_storage.delete_snapshot_metadata('{rid}', sensitive_keys)", f"openstack volume snapshot unset --property <sensitive_key> {rid}"),
            "container": (f"conn.object_store.delete_container_metadata('{rid}', sensitive_keys)", f"openstack container unset --property <sensitive_key> {rid}"),
        }
        sdk_line, cli_line = sdk_map.get(kind, (f"# Strip sensitive metadata on {rid}", f"# Remove sensitive metadata on {rid}"))
        return (
            f"# openstacksdk: Remove sensitive metadata keys on {kind} '{resource_name}'\n{sdk_line}",
            cli_line,
            f"# Restore removed metadata keys from saved rollback_snapshot if needed",
        )
    if action_id == "openstack_harden_swift_container":
        mode = params.get("mode", "acl_global")
        cli_hint = params.get("official_openstack_cli") or f"swift post --read-acl '' {rid}"
        return (
            f"# openstacksdk: Harden Swift container '{resource_name}' (mode='{mode}')\nconn.object_store.set_container_metadata('{rid}', ...)",
            cli_hint,
            f"# Restore previous Swift container ACL/sync/versioning headers from rollback_snapshot",
        )
    cli_hint = params.get("official_openstack_cli") or f"# OpenStack CLI remediation for {rid}"
    return (
        f"# openstacksdk action '{action_id}' on {rid}",
        cli_hint,
        f"# Rollback action for {rid}",
    )


def _build_fallback_plan(finding: Dict[str, Any], kb_entry: Optional[KBEntry]) -> Dict[str, Any]:
    """
    Fallback deterministic plan generated directly from the verified KB entry
    if the external LLM inference server is unreachable or offline.
    """
    rule_id = finding.get("rule_id", finding.get("check_id", "Unknown"))
    resource_id = finding.get("resource_id", "Target Resource")
    resource_name = finding.get("resource_name", "Target Resource")
    resource_type = finding.get("resource_type", "VirtualMachine")
    observed = finding.get("observed_value", "Non-compliant")
    expected = finding.get("expected_value", "Compliant baseline")

    is_guided = _check_is_guided(finding, kb_entry)
    is_os = _is_openstack_finding(finding, kb_entry)

    if is_guided and is_os:
        kb_params = (kb_entry.execution or {}).get("params", {}) if kb_entry else {}
        kb_impact = (kb_entry.guidance or {}).get("impact", {}) if kb_entry else {}
        cli_cmd = kb_params.get("official_openstack_cli") or f"# Inspect {rule_id} on {resource_name} ({resource_id}) via OpenStack CLI"
        custom_steps = kb_params.get("official_runbook_steps")
        if isinstance(custom_steps, list) and custom_steps:
            runbook = list(custom_steps) + [
                "Trigger a new OpenStack Compliance Scan to verify the finding transitions to PASS."
            ]
        else:
            runbook = [
                f"Authenticate to OpenStack Horizon or load your OpenStack RC credentials for '{resource_name}' ({resource_id}).",
                f"Review finding '{rule_id}' ({observed}).",
                f"Apply the required baseline ({expected}) using Horizon or the OpenStack CLI command shown below.",
                "Trigger a new OpenStack Compliance Scan to confirm the finding transitions to PASS.",
            ]
        return {
            "root_cause": (
                f"OpenStack resource '{resource_name}' ({resource_type}) requires guided remediation for check '{rule_id}'. "
                f"Observed state: '{observed}'. Automated 1-click execution is locked for safety."
            ),
            "operational_impact": {
                "downtime": bool(kb_impact.get("downtime", False)),
                "reboot_required": bool(kb_impact.get("reboot_required", False)),
                "notes": kb_impact.get("notes") or "Manual administrative review/configuration required in OpenStack.",
            },
            "is_automated": False,
            "remediation_mode": "guided",
            "runbook_steps": runbook,
            "pyvmomi_script": (
                f"# [GUIDED REMEDIATION] Automated 1-click openstacksdk execution is disabled for {rule_id}.\n"
                f"# Target: {resource_name} ({resource_id})\n"
                f"# Apply the OpenStack CLI / Horizon steps and re-run the Compliance Scan to verify."
            ),
            "powercli_script": cli_cmd,
            "rollback_script": f"# Restore previous configuration for {resource_name} ({resource_id}) if needed.",
            "risk_level": ((kb_entry.execution or {}).get("min_risk", "medium")) if kb_entry else "medium",
            "synthesized_by": "deterministic_fallback",
        }

    if is_guided:
        kb_params = (kb_entry.execution or {}).get("params", {}) if kb_entry else {}
        kb_impact = (kb_entry.guidance or {}).get("impact", {}) if kb_entry else {}
        setting_loc = kb_params.get("setting_location") or finding.get("setting_location") or "vSphere Client"
        official_pcli = (
            kb_params.get("official_powercli_remediation")
            or kb_params.get("official_powercli_assessment")
            or finding.get("powercli_assessment")
            or f"# Diagnostic inspection for {rule_id}\nGet-VMHost '{resource_name}' | Get-AdvancedSetting -Name '{rule_id}'"
        )
        runbook = [
            f"Log in to the vSphere Client or Host Client for '{resource_name}' with administrative credentials.",
            f"Navigate to '{setting_loc}' for control '{rule_id}'.",
            f"Configure parameter ({kb_params.get('config_param') or rule_id}) to match the required baseline: '{expected}'.",
            "Verify the configuration using the official VMware PowerCLI command provided below.",
            "Run a new Compliance Scan in the Compliance Engine. The finding will automatically update to PASS upon successful audit."
        ]
        return {
            "root_cause": (
                f"Resource '{resource_name}' ({resource_type}) requires guided manual remediation for control {rule_id}. "
                f"Observed value is '{observed}', which deviates from the required baseline '{expected}'. "
                f"Automated 1-click execution is locked for safety to prevent unintended operational disruption."
            ),
            "operational_impact": {
                "downtime": bool(kb_impact.get("downtime", False)),
                "reboot_required": bool(kb_impact.get("reboot_required", False)),
                "notes": kb_impact.get("notes") or "Manual administrative configuration required. Review prerequisites before applying.",
            },
            "is_automated": False,
            "remediation_mode": "guided",
            "runbook_steps": runbook,
            "pyvmomi_script": (
                f"# [GUIDED REMEDIATION] Programmatic execution locked for {rule_id}.\n"
                f"# Target: {resource_name} ({resource_type})\n"
                f"# Please execute the manual runbook steps in vSphere Client ({setting_loc}).\n"
                f"# Run a new Compliance Scan to audit and verify that this finding changes to PASS."
            ),
            "powercli_script": official_pcli,
            "rollback_script": (
                f"# To rollback {rule_id}, restore previous observed configuration: '{observed}'\n"
                f"# via {setting_loc} on {resource_name}."
            ),
            "risk_level": ((kb_entry.execution or {}).get("min_risk", "low")) if kb_entry else "low",
            "synthesized_by": "deterministic_fallback",
        }

    if kb_entry and kb_entry.execution:
        action_id = kb_entry.execution.get("action_id", "")
        params = kb_entry.execution.get("params", {})
        guidance = kb_entry.guidance or {}
        impact = guidance.get("impact", {"downtime": False, "reboot_required": False, "notes": "No downtime anticipated."})

        if action_id.startswith("openstack_"):
            sdk_script, cli_script, rb_script = _build_openstack_scripts(
                action_id, params, resource_id, resource_name, resource_type
            )
            return {
                "root_cause": (
                    f"OpenStack resource '{resource_name}' ({resource_type}) failed check '{rule_id}'. "
                    f"Observed: '{observed}'. Applying '{action_id}' brings it into compliance."
                ),
                "operational_impact": impact,
                "is_automated": True,
                "remediation_mode": "automated",
                "pyvmomi_script": sdk_script,
                "powercli_script": cli_script,
                "rollback_script": rb_script,
                "risk_level": kb_entry.execution.get("min_risk", "low"),
                "synthesized_by": "deterministic_fallback",
            }

        # Generate pyVmomi and PowerCLI scripts based on action_id
        if action_id == "set_vm_config_field":
            field = params.get("field", "migrateEncryption")
            val = params.get("value", "required")
            if field == "flags.enableLogging":
                pyvmomi = (
                    f"# pyVmomi VM Flag Reconfiguration for {resource_name}\n"
                    f"spec = vim.vm.ConfigSpec()\n"
                    f"spec.flags = vim.vm.FlagInfo(enableLogging={bool(val)})\n"
                    f"task = vm.ReconfigVM_Task(spec)"
                )
                powercli = f"Get-VM '{resource_name}' | Get-AdvancedSetting -Name 'logging' | Set-AdvancedSetting -Value '{bool(val)}' -Confirm:$false"
                rollback = (
                    f"# Rollback VM logging flag to False\n"
                    f"spec = vim.vm.ConfigSpec()\n"
                    f"spec.flags = vim.vm.FlagInfo(enableLogging=False)\n"
                    f"task = vm.ReconfigVM_Task(spec)"
                )
            else:
                pyvmomi = (
                    f"# pyVmomi Reconfiguration for {resource_name}\n"
                    f"spec = vim.vm.ConfigSpec()\n"
                    f"spec.{field} = '{val}'\n"
                    f"task = vm.ReconfigVM_Task(spec)"
                )
                powercli = f"Set-VM -VM '{resource_name}' -{field.capitalize()} {val.capitalize()} -Confirm:$false"
                rollback = (
                    f"# Rollback to previous state ({observed})\n"
                    f"spec = vim.vm.ConfigSpec()\n"
                    f"spec.{field} = '{observed}'\n"
                    f"task = vm.ReconfigVM_Task(spec)"
                )
        elif action_id == "set_vm_extra_config":
            key_name = params.get("key", "RemoteDisplay.maxConnections")
            val = params.get("value", "TRUE")
            pyvmomi = (
                f"# pyVmomi VM Advanced Parameter for {resource_name}\n"
                f"spec = vim.vm.ConfigSpec()\n"
                f"spec.extraConfig = [vim.option.OptionValue(key='{key_name}', value='{val}')]\n"
                f"task = vm.ReconfigVM_Task(spec)"
            )
            powercli = f"Get-VM '{resource_name}' | New-AdvancedSetting -Name '{key_name}' -Value '{val}' -Force -Confirm:$false"
            rollback = (
                f"# Rollback '{key_name}' to previous state ({observed})\n"
                f"spec = vim.vm.ConfigSpec()\n"
                f"spec.extraConfig = [vim.option.OptionValue(key='{key_name}', value='{observed}')]\n"
                f"task = vm.ReconfigVM_Task(spec)"
            )
        elif action_id == "set_host_advanced_option":
            opt = params.get("option", "Security.AccountUnlockTime")
            val = params.get("value", 900)
            val_repr = repr(val)
            pyvmomi = (
                f"# pyVmomi Host Advanced Option for {resource_name}\n"
                f"opt_val = vim.option.OptionValue(key='{opt}', value={val_repr})\n"
                f"host.configManager.advancedOption.UpdateOptions([opt_val])"
            )
            powercli = f"Get-VMHost '{resource_name}' | Get-AdvancedSetting -Name '{opt}' | Set-AdvancedSetting -Value {val_repr} -Confirm:$false"
            rollback = (
                f"# Rollback option '{opt}' to previous value ({observed})\n"
                f"opt_val = vim.option.OptionValue(key='{opt}', value={repr(observed)})\n"
                f"host.configManager.advancedOption.UpdateOptions([opt_val])"
            )
        elif action_id == "manage_host_service":
            svc_id = params.get("service_id", "TSM-SSH")
            target_state = params.get("state", "stopped")
            policy = params.get("policy", "off")
            svc_call = "StartService" if target_state == "running" else "StopService"
            rev_call = "StopService" if target_state == "running" else "StartService"
            pyvmomi = (
                f"# pyVmomi ESXi Service Management for {resource_name}\n"
                f"svc_sys = host.configManager.serviceSystem\n"
                f"svc_sys.{svc_call}(id='{svc_id}')\n"
                f"svc_sys.UpdateServicePolicy(id='{svc_id}', policy='{policy}')"
            )
            ps_cmd = "Start-VMHostService" if target_state == "running" else "Stop-VMHostService"
            powercli = f"Get-VMHost '{resource_name}' | Get-VMHostService | Where-Object {{ $_.Key -eq '{svc_id}' }} | {ps_cmd} -Confirm:$false | Set-VMHostService -Policy '{policy}'"
            rollback = (
                f"# Rollback ESXi service '{svc_id}'\n"
                f"svc_sys = host.configManager.serviceSystem\n"
                f"svc_sys.{rev_call}(id='{svc_id}')"
            )
        elif action_id == "set_vswitch_security_policy":
            pol_field = params.get("policy_field", "forgedTransmits")
            val = bool(params.get("value", False))
            pyvmomi = (
                f"# pyVmomi Standard vSwitch Security Policy for {resource_name}\n"
                f"for vs in host.configManager.networkSystem.networkInfo.vswitch:\n"
                f"    spec = vs.spec\n"
                f"    spec.policy.security.{pol_field} = {val}\n"
                f"    host.configManager.networkSystem.UpdateVirtualSwitch(vswitchName=vs.name, spec=spec)"
            )
            ps_flag = {"allowPromiscuous": "AllowPromiscuous", "macChanges": "MacChanges", "forgedTransmits": "ForgedTransmits"}.get(pol_field, pol_field)
            powercli = f"Get-VMHost '{resource_name}' | Get-VirtualSwitch -Standard | Get-SecurityPolicy | Set-SecurityPolicy -{ps_flag} ${str(val).lower()} -Confirm:$false"
            rollback = (
                f"# Rollback Standard vSwitch {pol_field} on {resource_name}\n"
                f"# Restores prior security policy per vSwitch."
            )
        elif action_id == "set_vcenter_advanced_option":
            opt = params.get("option", "vpxd.event.syslog.enabled")
            val_repr = repr(params.get("value", True))
            pyvmomi = (
                f"# pyVmomi vCenter Server Advanced Setting\n"
                f"opt_val = vim.option.OptionValue(key='{opt}', value={val_repr})\n"
                f"content.setting.UpdateValues([opt_val])"
            )
            powercli = f"Get-AdvancedSetting -Entity $global:DefaultVIServer -Name '{opt}' | Set-AdvancedSetting -Value {val_repr} -Confirm:$false"
            rollback = (
                f"# Rollback vCenter option '{opt}' to previous value ({observed})\n"
                f"content.setting.UpdateValues([vim.option.OptionValue(key='{opt}', value={repr(observed)})])"
            )
        elif action_id == "set_dvs_security_policy":
            pol_field = params.get("policy_field", "forgedTransmits")
            val = bool(params.get("value", False))
            pyvmomi = (
                f"# pyVmomi Distributed Portgroup Security Policy\n"
                f"spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)\n"
                f"spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()\n"
                f"spec.defaultPortConfig.securityPolicy = vim.dvs.VmwareDistributedVirtualSwitch.SecurityPolicy()\n"
                f"setattr(spec.defaultPortConfig.securityPolicy, '{pol_field}', vim.BoolPolicy(value={val}))\n"
                f"pg.ReconfigureDVPortgroup_Task(spec)"
            )
            ps_flag = {"allowPromiscuous": "AllowPromiscuous", "macChanges": "MacChanges", "forgedTransmits": "ForgedTransmits"}.get(pol_field, pol_field)
            powercli = f"Get-VDPortgroup | Get-VDSecurityPolicy | Set-VDSecurityPolicy -{ps_flag} ${str(val).lower()} -Confirm:$false"
            rollback = f"# Rollback DVS portgroup {pol_field} policy to pre-remediation state."
        elif action_id == "set_dvs_portgroup_policy":
            mode = params.get("mode", "reset_at_disconnect")
            if mode == "disable_mac_learning":
                pyvmomi = (
                    f"# pyVmomi Disable MAC Learning on DVS Portgroup\n"
                    f"spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)\n"
                    f"spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()\n"
                    f"spec.defaultPortConfig.macManagementPolicy = vim.dvs.VmwareDistributedVirtualSwitch.MacManagementPolicy(\n"
                    f"    macLearningPolicy=vim.dvs.VmwareDistributedVirtualSwitch.MacLearningPolicy(enabled=False)\n"
                    f")\n"
                    f"pg.ReconfigureDVPortgroup_Task(spec)"
                )
            elif mode == "disable_ipfix":
                pyvmomi = (
                    f"# pyVmomi Disable IPFIX/NetFlow on DVS Portgroup\n"
                    f"spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)\n"
                    f"spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy(\n"
                    f"    ipfixEnabled=vim.BoolPolicy(value=False, inherited=False)\n"
                    f")\n"
                    f"pg.ReconfigureDVPortgroup_Task(spec)"
                )
            else:
                pyvmomi = (
                    f"# pyVmomi Distributed Portgroup Policy ({mode})\n"
                    f"spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)\n"
                    f"spec.policy = pg.config.policy\n"
                    f"pg.ReconfigureDVPortgroup_Task(spec)"
                )
            powercli = params.get("official_powercli_remediation") or "Get-VDPortgroup | Set-VDPortgroup -Confirm:$false"
            rollback = f"# Rollback DVS portgroup policy ({mode}) to prior values."
        elif action_id == "set_dvs_discovery_protocol":
            op = params.get("operation", "none")
            pyvmomi = (
                f"# pyVmomi Distributed Switch Discovery Protocol\n"
                f"spec = vim.dvs.VmwareDistributedVirtualSwitch.ConfigSpec(configVersion=dvs.config.configVersion)\n"
                f"spec.linkDiscoveryProtocolConfig = vim.host.LinkDiscoveryProtocolConfig(protocol='cdp', operation='{op}')\n"
                f"dvs.ReconfigureDvs_Task(spec)"
            )
            powercli = f"Get-VDSwitch | Set-VDSwitch -LinkDiscoveryProtocolOperation '{op}' -Confirm:$false"
            rollback = f"# Rollback DVS discovery protocol operation to pre-remediation value."
        else:
            pyvmomi = f"# Reconfiguration required for {rule_id}\n# Target: {resource_name}"
            powercli = f"# PowerCLI script for {rule_id}"
            rollback = f"# Rollback script for {rule_id}"

        official_pcli = params.get("official_powercli_remediation")
        if official_pcli and official_pcli != "N/A":
            powercli = official_pcli

        return {
            "root_cause": (
                f"Resource '{resource_name}' ({resource_type}) is non-compliant with standard {rule_id}. "
                f"Observed value is '{observed}', which deviates from the required baseline '{expected}'."
            ),
            "operational_impact": impact,
            "pyvmomi_script": pyvmomi,
            "powercli_script": powercli,
            "rollback_script": rollback,
            "risk_level": kb_entry.execution.get("min_risk", "low"),
            "synthesized_by": "deterministic_fallback",
        }

    return {
        "root_cause": f"Resource '{resource_name}' failed audit check {rule_id}. Observed: '{observed}', Expected: '{expected}'.",
        "operational_impact": {"downtime": False, "reboot_required": False, "notes": "Standard configuration update."},
        "pyvmomi_script": f"# pyVmomi script for {rule_id} on {resource_name}",
        "powercli_script": f"# PowerCLI command for {rule_id}",
        "rollback_script": f"# Rollback command for {rule_id}",
        "risk_level": "medium",
        "synthesized_by": "deterministic_fallback",
    }


async def generate_remediation_plan(
    finding: Dict[str, Any],
    kb_entry: Optional[KBEntry] = None,
) -> Dict[str, Any]:
    """
    Calls the local OpenAI-compatible inference server (Qwen/Qwen3.8-27B) via httpx
    to generate a complete, structured remediation plan grounded in the verified KB entry.
    Falls back gracefully to a deterministic template if the server is offline.
    """
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    resource_name = finding.get("resource_name", "Target Resource")
    resource_type = finding.get("resource_type", "VirtualMachine")
    observed = finding.get("observed_value", "Non-compliant")
    expected = finding.get("expected_value", "Compliant baseline")
    title = finding.get("title", rule_id)
    description = finding.get("description", "")

    kb_context = ""
    if kb_entry:
        kb_params = kb_entry.execution.get("params", {}) if kb_entry.execution else {}
        kb_context = (
            f"VERIFIED KNOWLEDGE BASE ENTRY (Official VMware SCG 8.0):\n"
            f"- Objective: {kb_entry.objective}\n"
            f"- Execution Action ID: {kb_entry.execution.get('action_id')}\n"
            f"- Action Needed: {kb_params.get('action_needed', 'Audit')} | Is Default: {kb_params.get('is_default', 'N/A')} | VCF Compatible: {kb_params.get('vcf_compatible', True)}\n"
            f"- Target Parameters: {json.dumps(kb_params)}\n"
            f"- Minimum Risk: {kb_entry.execution.get('min_risk')}\n"
            f"- Guidance Prerequisites: {json.dumps(kb_entry.guidance.get('prerequisites', []))}\n"
            f"- Guidance Operational Impact: {json.dumps(kb_entry.guidance.get('impact', {}))}\n"
            f"- Known Failure Modes: {json.dumps(kb_entry.guidance.get('failure_modes', []))}\n"
        )

    is_guided = _check_is_guided(finding, kb_entry)
    is_os = _is_openstack_finding(finding, kb_entry)

    if is_os:
        if is_guided:
            system_prompt = (
                "You are an expert OpenStack Cloud Security & Automation Engineer. "
                "Analyze a non-compliant OpenStack finding that requires GUIDED MANUAL REMEDIATION. "
                "Automated 1-click execution is locked for safety. Provide a clear administrator runbook and OpenStack CLI command.\n\n"
                "STRICT CONSTRAINTS:\n"
                "1. Output ONLY valid, parseable JSON (no markdown outside the JSON block).\n"
                "2. Set is_automated to false and remediation_mode to 'guided'.\n"
                "3. Keep the JSON keys 'pyvmomi_script' (put short openstacksdk note), 'powercli_script' (put exact openstack CLI command), and 'rollback_script' for API schema compatibility.\n"
                "4. Escape all newlines inside JSON strings as \\n."
            )
            user_prompt = (
                f"NON-COMPLIANT GUIDED OPENSTACK FINDING:\n"
                f"- Check ID: {rule_id}\n"
                f"- Title: {title}\n"
                f"- Target Resource: {resource_name} (ID: {finding.get('resource_id', '')}, Type: {resource_type})\n"
                f"- Observed: {observed}\n"
                f"- Required Baseline: {expected}\n"
                f"- Rationale: {description}\n\n"
                f"{kb_context}\n"
                "Output a JSON object matching this exact schema:\n"
                "{\n"
                '  "root_cause": "Clear 2-sentence explanation of why manual configuration is needed and risks of current state",\n'
                '  "operational_impact": {"downtime": false, "reboot_required": false, "notes": "Admin prerequisites or impact"},\n'
                '  "is_automated": false,\n'
                '  "remediation_mode": "guided",\n'
                '  "runbook_steps": ["Step 1: ...", "Step 2: ...", "Step 3: ..."],\n'
                '  "pyvmomi_script": "# Guided manual remediation: openstacksdk execution locked.",\n'
                '  "powercli_script": "openstack ... CLI command",\n'
                '  "rollback_script": "Command/step to revert",\n'
                '  "risk_level": "low | medium | high"\n'
                "}"
            )
        else:
            system_prompt = (
                "You are an expert OpenStack Cloud Security & Automation Engineer. "
                "Analyze a non-compliant OpenStack finding and output a production-grade remediation plan.\n\n"
                "STRICT CONSTRAINTS:\n"
                "1. Output ONLY valid, parseable JSON (no markdown outside the JSON block).\n"
                "2. Keep the JSON keys 'pyvmomi_script' (put concise openstacksdk Python lines using `conn`), 'powercli_script' (put exact `openstack` CLI command), and 'rollback_script' for API schema compatibility.\n"
                "3. Escape all newlines inside JSON strings as \\n.\n"
                "4. Base your technical parameters on the VERIFIED KNOWLEDGE BASE ENTRY when provided."
            )
            user_prompt = (
                f"NON-COMPLIANT OPENSTACK FINDING:\n"
                f"- Check ID: {rule_id}\n"
                f"- Title: {title}\n"
                f"- Target Resource: {resource_name} (ID: {finding.get('resource_id', '')}, Type: {resource_type})\n"
                f"- Observed: {observed}\n"
                f"- Required Baseline: {expected}\n"
                f"- Rationale: {description}\n\n"
                f"{kb_context}\n"
                "Output a JSON object matching this exact schema:\n"
                "{\n"
                '  "root_cause": "Clear 2-sentence explanation of the misconfiguration and security risk",\n'
                '  "operational_impact": {"downtime": false, "reboot_required": false, "notes": "Exact workload impact"},\n'
                '  "pyvmomi_script": "conn.compute.lock_server(\'<id>\')",\n'
                '  "powercli_script": "openstack server lock <id>",\n'
                '  "rollback_script": "conn.compute.unlock_server(\'<id>\')",\n'
                '  "risk_level": "low | medium | high"\n'
                "}"
            )
    elif is_guided:
        system_prompt = (
            "You are an expert VMware Infrastructure Security & Automation Engineer. "
            "Your task is to analyze a non-compliant vSphere configuration finding that requires GUIDED MANUAL REMEDIATION. "
            "Automated 1-click execution is locked for safety. Provide a clear, production-grade administrator runbook and diagnostic PowerCLI command.\n\n"
            "STRICT CONSTRAINTS:\n"
            "1. Output ONLY valid, parseable JSON. Do not include markdown preamble or conversational text outside the JSON block.\n"
            "2. Set is_automated to false and remediation_mode to 'guided'.\n"
            "3. Provide runbook_steps as a list of clear sequential strings for the sysadmin.\n"
            "4. In all JSON string fields, all newlines MUST be properly escaped as \\n so the JSON remains valid.\n"
            "5. Base your guidance on standard vSphere 8.0 administration."
        )
        user_prompt = (
            f"NON-COMPLIANT GUIDED FINDING:\n"
            f"- Rule ID: {rule_id}\n"
            f"- Title: {title}\n"
            f"- Target Resource: {resource_name} ({resource_type})\n"
            f"- Observed (Current) Value: {observed}\n"
            f"- Required Baseline Value: {expected}\n"
            f"- Rationale: {description}\n\n"
            f"{kb_context}\n"
            "Output a JSON object matching this exact schema:\n"
            "{\n"
            '  "root_cause": "Clear 2-sentence explanation of why manual configuration is needed and risks of current state",\n'
            '  "operational_impact": {\n'
            '    "downtime": false,\n'
            '    "reboot_required": false,\n'
            '    "notes": "Explanation of administrator prerequisites or maintenance window"\n'
            '  },\n'
            '  "is_automated": false,\n'
            '  "remediation_mode": "guided",\n'
            '  "runbook_steps": [\n'
            '    "Step 1: Log in to vSphere Client...",\n'
            '    "Step 2: Navigate to target configuration...",\n'
            '    "Step 3: Apply baseline...",\n'
            '    "Step 4: Verify and trigger a new Compliance Scan to update status to PASS."\n'
            '  ],\n'
            '  "pyvmomi_script": "# Guided manual remediation: Programmatic execution locked.\\n# Run a new scan after applying manual changes to verify.",\n'
            '  "powercli_script": "PowerCLI diagnostic assessment command",\n'
            '  "rollback_script": "Step or command to revert to previous state",\n'
            '  "risk_level": "low | medium | high"\n'
            "}"
        )
    else:
        system_prompt = (
            "You are an expert VMware Infrastructure Security & Automation Engineer. "
            "Your task is to analyze a non-compliant vSphere configuration finding and output an authoritative, "
            "production-grade remediation plan.\n\n"
            "STRICT CONSTRAINTS:\n"
            "1. Output ONLY valid, parseable JSON. Do not include markdown preamble or conversational text outside the JSON block.\n"
            "2. Keep pyvmomi_script and rollback_script focused and concise (only the vim.vm.ConfigSpec / ReconfigVM_Task lines; do NOT include connection boilerplate, imports, or credentials).\n"
            "3. In all JSON string fields, all newlines MUST be properly escaped as \\n so the JSON remains valid.\n"
            "4. The PowerCLI command must be exact and valid PowerShell.\n"
            "5. The rollback_script must safely revert the resource back to its observed state.\n"
            "6. Base your technical parameters on the provided VERIFIED KNOWLEDGE BASE ENTRY where provided."
        )

        user_prompt = (
            f"NON-COMPLIANT AUDIT FINDING:\n"
            f"- Rule ID: {rule_id}\n"
            f"- Title: {title}\n"
            f"- Target Resource: {resource_name} ({resource_type})\n"
            f"- Observed (Current) Value: {observed}\n"
            f"- Required Baseline Value: {expected}\n"
            f"- Rationale: {description}\n\n"
            f"{kb_context}\n"
            "Output a JSON object matching this exact schema:\n"
            "{\n"
            '  "root_cause": "Clear 2-sentence explanation of the vulnerability and why current state is a risk",\n'
            '  "operational_impact": {\n'
            '    "downtime": false,\n'
            '    "reboot_required": false,\n'
            '    "notes": "Exact explanation of workload impact or cluster dependencies"\n'
            '  },\n'
            '  "pyvmomi_script": "spec = vim.vm.ConfigSpec()\\nspec.migrateEncryption = \'required\'\\ntask = vm.ReconfigVM_Task(spec)",\n'
            '  "powercli_script": "Exact PowerCLI one-liner command to apply the change",\n'
            '  "rollback_script": "spec = vim.vm.ConfigSpec()\\nspec.migrateEncryption = \'opportunistic\'\\ntask = vm.ReconfigVM_Task(spec)",\n'
            '  "risk_level": "low | medium | high"\n'
            "}"
        )

    llm_messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    url, headers, payload = _build_llm_request(
        messages=llm_messages,
        temperature=0.2,
        max_tokens=1200,
        stream=False,
    )

    t0 = time.perf_counter()

    with trace_context_attrs(
        trace_name="remediation_suggest",
        tags=["remediation", rule_id],
        metadata={"resource_name": resource_name, "is_guided": is_guided},
    ):
        with observe_span(
            "generate_remediation_plan",
            as_type="generation",
            model=settings.LLM_MODEL_NAME,
            model_parameters={"temperature": 0.2, "max_tokens": 1200},
            input=llm_messages,
        ) as gen_obs:
            try:
                async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
                    resp = await client.post(url, json=payload, headers=headers)
                    resp.raise_for_status()
                    data = resp.json()
                    raw_content = data["choices"][0]["message"]["content"]
                    plan = _clean_json_response(raw_content)

                    # Pin verified official CLI & SDK remediation scripts from KBEntry
                    if kb_entry and kb_entry.execution:
                        kb_params = kb_entry.execution.get("params", {})
                        official_pcli = kb_params.get("official_powercli_remediation")
                        official_os_cli = kb_params.get("official_openstack_cli")
                        if official_pcli and official_pcli != "N/A":
                            plan["powercli_script"] = official_pcli
                        elif official_os_cli and is_guided:
                            plan["powercli_script"] = official_os_cli
                        elif kb_params.get("official_powercli_assessment") and is_guided:
                            plan["powercli_script"] = kb_params["official_powercli_assessment"]
                        if not is_guided:
                            fb_plan = _build_fallback_plan(finding, kb_entry)
                            if fb_plan.get("pyvmomi_script"):
                                plan["pyvmomi_script"] = fb_plan["pyvmomi_script"]
                            if is_os and fb_plan.get("powercli_script"):
                                plan["powercli_script"] = fb_plan["powercli_script"]
                            if is_os and fb_plan.get("rollback_script"):
                                plan["rollback_script"] = fb_plan["rollback_script"]
                            plan["is_automated"] = True
                            plan["remediation_mode"] = "automated"
                    elif is_os and not is_guided:
                        fb_plan = _build_fallback_plan(finding, kb_entry)
                        plan["is_automated"] = True
                        plan["remediation_mode"] = "automated"

                    plan["synthesized_by"] = "ai_agent"
                    plan["latency_ms"] = int((time.perf_counter() - t0) * 1000)
                    safe_update_obs(
                        gen_obs,
                        output=plan,
                        usage_details=extract_usage_details(data),
                    )
                    print(f"[PERF] /suggest control={rule_id} duration={plan['latency_ms']}ms synthesized_by=ai_agent")
                    return plan

            except Exception as e:
                latency_ms = int((time.perf_counter() - t0) * 1000)
                print(f"[WARN] LLM inference failed or unreachable at {url}: {e}. Utilizing verified fallback plan ({latency_ms}ms).")
                plan = _build_fallback_plan(finding, kb_entry)
                plan["synthesized_by"] = "deterministic_fallback"
                plan["latency_ms"] = latency_ms
                safe_update_obs(gen_obs, output=plan, level="WARNING", status_message=str(e))
                return plan


def _build_remediation_chat_messages(
    finding: Dict[str, Any],
    kb_entry: Optional[KBEntry],
    user_message: str,
    history: List[Dict[str, str]],
) -> List[Dict[str, str]]:
    """Build consistent finding + verified KB context messages for drawer chat endpoints."""
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    resource_name = finding.get("resource_name", "Target Resource")
    resource_type = finding.get("resource_type", "VirtualMachine")
    observed = finding.get("observed_value", "Non-compliant")
    expected = finding.get("expected_value", "Compliant baseline")

    kb_info = ""
    if kb_entry:
        kb_info = (
            f"Verified KB Baseline: {json.dumps(kb_entry.execution.get('params'))}\n"
            f"Prerequisites: {json.dumps(kb_entry.guidance.get('prerequisites', []))}\n"
            f"Impact: {json.dumps(kb_entry.guidance.get('impact', {}))}\n"
            f"Failure modes: {json.dumps(kb_entry.guidance.get('failure_modes', []))}\n"
        )

    platform_advisor = "OpenStack Cloud Security Advisor" if _is_openstack_finding(finding, kb_entry) else "VMware Infrastructure Security Advisor"
    system_prompt = (
        f"You are an expert {platform_advisor} embedded in a compliance auditing platform. "
        "The sysadmin is reviewing a non-compliant finding before applying remediation. "
        "Answer their question clearly, professionally, and concisely in GitHub Flavored Markdown. "
        "Be factual and grounded in the finding context and verified KB entry provided. Do not guess."
    )

    context_summary = (
        f"CONTEXT OF THIS FINDING:\n"
        f"- Target Resource: {resource_name} ({resource_type})\n"
        f"- Control ID: {rule_id}\n"
        f"- Observed: '{observed}', Required Baseline: '{expected}'\n"
        f"{kb_info}"
    )

    messages = [{"role": "system", "content": f"{system_prompt}\n\n{context_summary}"}]
    for msg in history[-6:]:
        messages.append({"role": msg.get("role", "user"), "content": msg.get("content", "")})
    messages.append({"role": "user", "content": user_message})
    return messages


async def chat_with_remediation_advisor(
    finding: Dict[str, Any],
    kb_entry: Optional[KBEntry],
    user_message: str,
    history: List[Dict[str, str]] = [],
) -> str:
    """
    Provides interactive conversational guidance about a specific finding in the Slide-Over Drawer.
    Answers sysadmin questions regarding prerequisites, downtime, and blast radius.
    """
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    resource_name = finding.get("resource_name", "Target Resource")
    expected = finding.get("expected_value", "Compliant baseline")
    messages = _build_remediation_chat_messages(finding, kb_entry, user_message, history)

    url, headers, payload = _build_llm_request(
        messages=messages,
        temperature=0.4,
        max_tokens=800,
        stream=False,
    )

    with trace_context_attrs(
        trace_name="remediation_chat",
        tags=["remediation", rule_id],
        metadata={"resource_name": resource_name},
    ):
        with observe_span(
            "remediation_advisor_chat",
            as_type="generation",
            model=settings.LLM_MODEL_NAME,
            model_parameters={"temperature": 0.4, "max_tokens": 800},
            input=messages,
        ) as gen_obs:
            try:
                t0 = time.perf_counter()
                async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
                    resp = await client.post(url, json=payload, headers=headers)
                    resp.raise_for_status()
                    data = resp.json()
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    answer = data["choices"][0]["message"]["content"]
                    safe_update_obs(gen_obs, output=answer, usage_details=extract_usage_details(data))
                    print(f"[PERF] /chat control={rule_id} duration={elapsed_ms}ms")
                    return answer
            except Exception as e:
                print(f"[WARN] Chat inference failed: {e}")
                safe_update_obs(gen_obs, level="WARNING", status_message=str(e))
                return (
                    f"*(Notice: Inference service at {settings.LLM_BASE_URL} is currently unreachable)*\n\n"
                    f"**Verified KB Summary for {rule_id}:**\n"
                    f"- **Target:** `{resource_name}`\n"
                    f"- **Required State:** `{expected}`\n"
                    f"- **Downtime:** `{'No' if not (kb_entry and kb_entry.guidance.get('impact', {}).get('downtime')) else 'Yes'}`\n"
                    f"- **Prerequisites:** {', '.join(kb_entry.guidance.get('prerequisites', ['None specified'])) if kb_entry else 'Refer to SCG 8.0'}"
                )


async def stream_chat_with_remediation_advisor(
    finding: Dict[str, Any],
    kb_entry: Optional[KBEntry],
    user_message: str,
    history: List[Dict[str, str]] = [],
):
    """
    Streams interactive conversational guidance from the AI advisor using Server-Sent Events (SSE).
    Yields 'data: {"delta": "..."}\n\n' chunks with ~250ms initial Time-to-First-Token (TTFT).
    """
    rule_id = finding.get("rule_id", finding.get("check_id", ""))
    resource_name = finding.get("resource_name", "Target Resource")
    expected = finding.get("expected_value", "Compliant baseline")
    messages = _build_remediation_chat_messages(finding, kb_entry, user_message, history)

    url, headers, payload = _build_llm_request(
        messages=messages,
        temperature=0.4,
        max_tokens=800,
        stream=True,
    )

    t0 = time.perf_counter()
    first_token = True
    collected: List[str] = []

    with trace_context_attrs(
        trace_name="remediation_chat_stream",
        tags=["remediation", "sse", rule_id],
        metadata={"resource_name": resource_name},
    ):
        with observe_span(
            "remediation_advisor_stream",
            as_type="generation",
            model=settings.LLM_MODEL_NAME,
            model_parameters={"temperature": 0.4, "max_tokens": 800, "stream": True},
            input=messages,
        ) as stream_obs:
            try:
                first_token_at: Optional[datetime] = None
                stream_usage: Optional[Dict[str, int]] = None
                async with httpx.AsyncClient(timeout=settings.LLM_TIMEOUT_SECONDS) as client:
                    async with client.stream("POST", url, json=payload, headers=headers) as resp:
                        resp.raise_for_status()
                        async for line in resp.aiter_lines():
                            if not line:
                                continue
                            if line.startswith("data:"):
                                data_str = line[5:].strip()
                                if data_str == "[DONE]":
                                    break
                                try:
                                    chunk = json.loads(data_str)
                                    chunk_usage = extract_usage_details(chunk)
                                    if chunk_usage:
                                        stream_usage = chunk_usage
                                    delta = chunk.get("choices", [{}])[0].get("delta", {}).get("content", "")
                                    if delta:
                                        if first_token:
                                            first_token_at = datetime.now(timezone.utc)
                                            ttft_ms = int((time.perf_counter() - t0) * 1000)
                                            print(f"[PERF] /chat/stream TTFT: {ttft_ms}ms control={rule_id}")
                                            first_token = False
                                        collected.append(delta)
                                        yield f"data: {json.dumps({'delta': delta})}\n\n"
                                except json.JSONDecodeError:
                                    continue

                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                safe_update_obs(
                    stream_obs,
                    output="".join(collected).strip(),
                    completion_start_time=first_token_at,
                    usage_details=stream_usage,
                )
                print(f"[PERF] /chat/stream complete duration={elapsed_ms}ms control={rule_id}")
                yield f"data: {json.dumps({'done': True, 'latency_ms': elapsed_ms})}\n\n"

            except Exception as e:
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                safe_update_obs(stream_obs, level="WARNING", status_message=str(e))
                print(f"[WARN] Chat streaming failed or unreachable: {e} ({elapsed_ms}ms). Yielding verified fallback.")
                fallback_msg = (
                    f"*(Notice: Live inference stream unavailable - serving verified KB baseline)*\n\n"
                    f"**Verified KB Summary for {rule_id}:**\n"
                    f"- **Target:** `{resource_name}`\n"
                    f"- **Required State:** `{expected}`\n"
                    f"- **Downtime:** `{'No' if not (kb_entry and kb_entry.guidance.get('impact', {}).get('downtime')) else 'Yes'}`\n"
                    f"- **Prerequisites:** {', '.join(kb_entry.guidance.get('prerequisites', ['None specified'])) if kb_entry else 'Refer to SCG 8.0'}"
                )
                yield f"data: {json.dumps({'delta': fallback_msg})}\n\n"
                yield f"data: {json.dumps({'done': True, 'latency_ms': elapsed_ms})}\n\n"
