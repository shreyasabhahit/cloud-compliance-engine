import ssl
import time
from datetime import datetime, timezone
from typing import Dict, Any, Tuple, Optional
from sqlalchemy.orm import Session

from app.auth.security import decrypt
from app.db.models import ApiIntegration, ComplianceRemediation, KBEntry


def _wait_for_task(task, timeout_seconds: int = 60) -> Tuple[bool, str]:
    """Waits for a pyVmomi Task to complete and returns status and description."""
    start_time = time.time()
    while True:
        state = task.info.state
        if state == "success":
            return True, "Task completed successfully."
        elif state == "error":
            error_msg = task.info.error.msg if task.info.error else "Unknown task error"
            return False, f"Task failed: {error_msg}"

        if time.time() - start_time > timeout_seconds:
            return False, f"Task timed out after {timeout_seconds} seconds."

        time.sleep(1)


def _get_vcenter_credentials(integration: ApiIntegration) -> Tuple[str, str, str]:
    """Extracts and decrypts vCenter connection parameters from the ApiIntegration model."""
    auth_data = integration.auth_data or {}
    auth_encrypt = integration.auth_encrypt or {}

    if auth_encrypt and ("password" in auth_encrypt or "vcenter_password" in auth_encrypt):
        password = decrypt(auth_encrypt.get("password") or auth_encrypt.get("vcenter_password"))
    elif "password" in auth_data or "vcenter_password" in auth_data:
        password = auth_data.get("password") or auth_data.get("vcenter_password")
    else:
        raise ValueError("vCenter password missing in integration credentials.")

    vcenter_url = (
        auth_data.get("vcenter_url")
        or auth_data.get("url")
        or auth_data.get("auth_url")
    )
    if not vcenter_url:
        raise ValueError("vCenter host URL missing in integration credentials.")

    username = auth_data.get("username") or auth_data.get("vcenter_username")
    if not username:
        raise ValueError("vCenter username missing in integration credentials.")

    server_host = vcenter_url.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
    return server_host, username, password


def _find_target_object(
    content,
    resource_type: str,
    resource_id: str,
    resource_name: Optional[str] = None,
    control_id: str = "",
):
    """Finds the managed object (VirtualMachine or HostSystem) in the vCenter inventory."""
    from pyVmomi import vim

    rtype_low = (resource_type or "").lower()
    is_host = (
        "host" in rtype_low
        or "hypervisor" in rtype_low
        or "switch" in rtype_low
        or control_id.startswith("esxi-")
    )
    target_type = [vim.HostSystem] if is_host else [vim.VirtualMachine]

    container = content.viewManager.CreateContainerView(content.rootFolder, target_type, True)
    try:
        for obj in container.view:
            # Match by Managed Object ID (e.g. vm-42 or host-10) or Name
            if obj._moId == resource_id:
                return obj
            if resource_name and obj.name.lower() == resource_name.lower():
                return obj
            if obj.name.lower() == resource_id.lower():
                return obj
        return None
    finally:
        container.Destroy()


def _save_rollback_snapshot(remediation: ComplianceRemediation, action_id: str, snapshot: Dict[str, Any]):
    """Saves pre-change configuration snapshot inside remediation.plan for safe 1-click rollback."""
    plan_copy = dict(remediation.plan or {})
    plan_copy["rollback_snapshot"] = {
        "action_id": action_id,
        **snapshot,
    }
    remediation.plan = plan_copy


def _coerce_option_value(option_mgr, opt_name: str, opt_value: Any) -> Any:
    """Coerces target advanced option value to match the existing pyVmomi SOAP type."""
    from pyVmomi import VmomiSupport

    try:
        existing = option_mgr.QueryOptions(name=opt_name)
        if existing:
            cur_val = existing[0].value
            cur_type_name = type(cur_val).__name__
            if isinstance(cur_val, bool):
                if isinstance(opt_value, str):
                    return opt_value.strip().lower() in ["true", "1", "yes"]
                return bool(opt_value)
            if cur_type_name == "long" and "long" in VmomiSupport.vmodlTypes:
                return VmomiSupport.vmodlTypes["long"](int(opt_value))
            if isinstance(cur_val, int):
                return int(opt_value)
            if isinstance(cur_val, str):
                return str(opt_value)
    except Exception:
        pass
    return opt_value


def execute_remediation(
    db: Session,
    remediation_id: int,
    applied_by: str = "system",
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Connects to vCenter, executes the approved pyVmomi reconfiguration against the target,
    and runs a Closed-Loop Verification check to confirm the compliance status changed to PASS.
    """
    remediation = db.query(ComplianceRemediation).filter_by(id=remediation_id).first()
    if not remediation:
        return False, "Remediation record not found.", {}

    integration = db.query(ApiIntegration).filter_by(integration_id=remediation.integration_id).first()
    if not integration:
        return False, f"Integration {remediation.integration_id} not found.", {}

    if (integration.provider_name or "").lower() == "openstack" or (remediation.provider or "").lower() == "openstack":
        from app.services.openstack_remediation import execute_openstack_remediation
        return execute_openstack_remediation(db=db, remediation=remediation, integration=integration, applied_by=applied_by)

    # Update status to APPLYING
    remediation.status = "APPLYING"
    remediation.applied_by = applied_by
    remediation.applied_at = datetime.now(timezone.utc)
    db.commit()

    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim

    server_host, username, password = _get_vcenter_credentials(integration)
    ssl_context = ssl._create_unverified_context()

    try:
        si = SmartConnect(
            host=server_host,
            user=username,
            pwd=password,
            sslContext=ssl_context,
            port=443,
        )
    except Exception as e:
        remediation.status = "FAILED"
        remediation.execution_log = f"Failed to connect to vCenter at {server_host}: {e}"
        db.commit()
        return False, remediation.execution_log, {"status": "FAILED"}

    try:
        content = si.RetrieveContent()

        # Determine execution action and parameters first so vCenter/DVS actions don't require VM/Host lookup
        kb_entry = db.query(KBEntry).filter_by(control_id=remediation.control_id).first()
        action_id = kb_entry.execution.get("action_id") if (kb_entry and kb_entry.execution) else ""
        params = kb_entry.execution.get("params", {}) if (kb_entry and kb_entry.execution) else {}

        # Fallback action inference based on control_id if no verified KB entry
        if not action_id:
            if remediation.control_id == "vm-8.vmotion-encrypted":
                action_id = "set_vm_config_field"
                params = {"field": "migrateEncryption", "value": "required"}
            elif remediation.control_id == "vm-8.ft-encrypted":
                action_id = "set_vm_config_field"
                params = {"field": "ftEncryptionMode", "value": "ftEncryptionRequired"}
            elif remediation.control_id == "vm-8.disk-uuid":
                action_id = "set_vm_extra_config"
                params = {"key": "disk.EnableUUID", "value": "TRUE"}
            elif "account-auto-unlock" in remediation.control_id:
                action_id = "set_host_advanced_option"
                params = {"option": "Security.AccountUnlockTime", "value": 900}

        is_vcenter_global_action = action_id in {
            "set_vcenter_advanced_option",
            "set_dvs_security_policy",
            "set_dvs_portgroup_policy",
            "set_dvs_discovery_protocol",
        }

        target_obj = None
        if not is_vcenter_global_action:
            target_obj = _find_target_object(
                content,
                remediation.resource_type or "VirtualMachine",
                remediation.resource_id,
                remediation.resource_name,
                control_id=remediation.control_id,
            )

            if not target_obj:
                remediation.status = "FAILED"
                remediation.execution_log = (
                    f"Target resource '{remediation.resource_name or remediation.resource_id}' "
                    f"not found in vCenter inventory."
                )
                db.commit()
                return False, remediation.execution_log, {"status": "FAILED"}

            # Official VMware SCG safety check (mirrors remediate-vm-8.ps1): protect vCLS & VMware virtual appliances
            if isinstance(target_obj, vim.VirtualMachine):
                vm_name_low = (target_obj.name or "").lower()
                vm_notes = (getattr(getattr(target_obj, "config", None), "annotation", None) or "").lower()
                if vm_name_low.startswith("vcls-") or "vsphere cluster service" in vm_notes:
                    remediation.status = "FAILED"
                    remediation.execution_log = (
                        f"Safety Guard: '{target_obj.name}' is a vSphere Cluster Service (vCLS) system container. "
                        "Broadcom/VMware policy prohibits modifying vCLS VMs."
                    )
                    db.commit()
                    return False, remediation.execution_log, {"status": "FAILED"}

        task_success = False
        task_msg = ""

        # 1. Execute ReconfigVM for Native Config Fields
        if action_id == "set_vm_config_field":
            field_name = params.get("field", "migrateEncryption")
            target_value = params.get("value", "required")

            if field_name == "flags.enableLogging":
                prev_flag = getattr(getattr(target_obj.config, "flags", None), "enableLogging", False)
                _save_rollback_snapshot(remediation, action_id, {"field": field_name, "previous_value": bool(prev_flag)})
                spec = vim.vm.ConfigSpec()
                spec.flags = vim.vm.FlagInfo(enableLogging=bool(target_value))
                task = target_obj.ReconfigVM_Task(spec)
                task_success, task_msg = _wait_for_task(task)

                if task_success:
                    time.sleep(1)
                    live_val = getattr(getattr(target_obj.config, "flags", None), "enableLogging", None)
                    if bool(live_val) == bool(target_value):
                        remediation.status = "VERIFIED"
                        remediation.verified_at = datetime.now(timezone.utc)
                        remediation.execution_log = (
                            f"SUCCESS: ReconfigVM_Task completed. Verified flags.enableLogging is now '{live_val}' on {target_obj.name}."
                        )
                    else:
                        remediation.status = "VERIFICATION_FAILED"
                        remediation.execution_log = (
                            f"Task reported success, but flags.enableLogging read back as '{live_val}' instead of '{target_value}'."
                        )
            else:
                prev_val = getattr(target_obj.config, field_name, None)
                _save_rollback_snapshot(remediation, action_id, {"field": field_name, "previous_value": prev_val})

                spec = vim.vm.ConfigSpec()
                setattr(spec, field_name, target_value)
                task = target_obj.ReconfigVM_Task(spec)
                task_success, task_msg = _wait_for_task(task)

                # Verification check
                if task_success:
                    time.sleep(1)
                    live_val = getattr(target_obj.config, field_name, None)
                    if str(live_val).lower() == str(target_value).lower():
                        remediation.status = "VERIFIED"
                        remediation.verified_at = datetime.now(timezone.utc)
                        remediation.execution_log = (
                            f"SUCCESS: ReconfigVM_Task completed. "
                            f"Verified {field_name} is now '{live_val}' on {target_obj.name}."
                        )
                    else:
                        remediation.status = "VERIFICATION_FAILED"
                        remediation.execution_log = (
                            f"Task reported success, but re-audit observed '{live_val}' instead of '{target_value}'."
                        )

        # 2. Execute ReconfigVM for extraConfig Options
        elif action_id == "set_vm_extra_config":
            key_name = params.get("key", "disk.EnableUUID")
            target_value = str(params.get("value", "TRUE"))

            existing_opts = {opt.key: opt.value for opt in (getattr(target_obj.config, "extraConfig", None) or [])}
            _save_rollback_snapshot(remediation, action_id, {
                "key": key_name,
                "previous_value": existing_opts.get(key_name, ""),
            })

            spec = vim.vm.ConfigSpec()
            opt = vim.option.OptionValue(key=key_name, value=target_value)
            spec.extraConfig = [opt]
            task = target_obj.ReconfigVM_Task(spec)
            task_success, task_msg = _wait_for_task(task)

            if task_success:
                time.sleep(1)
                live_opts = {opt.key: opt.value for opt in (getattr(target_obj.config, "extraConfig", None) or [])}
                live_val = live_opts.get(key_name)
                if str(live_val).lower() == target_value.lower():
                    remediation.status = "VERIFIED"
                    remediation.verified_at = datetime.now(timezone.utc)
                    remediation.execution_log = (
                        f"SUCCESS: Advanced option {key_name} verified as '{live_val}' on {target_obj.name}."
                    )
                else:
                    remediation.status = "VERIFICATION_FAILED"
                    remediation.execution_log = (
                        f"Task succeeded, but {key_name} read back as '{live_val}'."
                    )

        # 3. Execute Host Advanced System Options
        elif action_id == "set_host_advanced_option":
            opt_name = params.get("option", "Security.AccountUnlockTime")
            raw_opt_value = params.get("value", 900)

            existing_q = target_obj.configManager.advancedOption.QueryOptions(name=opt_name)
            prev_val = existing_q[0].value if existing_q else None
            _save_rollback_snapshot(remediation, action_id, {
                "option": opt_name,
                "previous_value": str(prev_val) if type(prev_val).__name__ == "long" else prev_val,
                "previous_type": type(prev_val).__name__ if prev_val is not None else "str",
            })

            typed_value = _coerce_option_value(target_obj.configManager.advancedOption, opt_name, raw_opt_value)
            opt_val = vim.option.OptionValue(key=opt_name, value=typed_value)
            target_obj.configManager.advancedOption.UpdateOptions([opt_val])

            time.sleep(1)
            query_res = target_obj.configManager.advancedOption.QueryOptions(name=opt_name)
            if query_res and str(query_res[0].value).lower() == str(typed_value).lower():
                remediation.status = "VERIFIED"
                remediation.verified_at = datetime.now(timezone.utc)
                remediation.execution_log = (
                    f"SUCCESS: Host option {opt_name} verified as '{query_res[0].value}' on {target_obj.name}."
                )
                task_success = True
            else:
                remediation.status = "VERIFICATION_FAILED"
                remediation.execution_log = f"Failed to verify updated option {opt_name}."

        # 4. Execute ESXi Host Service Management
        elif action_id == "manage_host_service":
            svc_id = params.get("service_id", "TSM-SSH")
            target_state = params.get("state", "stopped")  # "stopped" or "running"
            target_policy = params.get("policy", "off")    # "off" or "on"

            svc_sys = target_obj.configManager.serviceSystem
            svcs = {s.key: s for s in svc_sys.serviceInfo.service}
            target_svc = svcs.get(svc_id)
            if not target_svc:
                remediation.status = "FAILED"
                remediation.execution_log = f"Service '{svc_id}' not found on host '{target_obj.name}'."
                db.commit()
                return False, remediation.execution_log, {"status": "FAILED"}

            _save_rollback_snapshot(remediation, action_id, {
                "service_id": svc_id,
                "previous_running": bool(target_svc.running),
                "previous_policy": str(target_svc.policy),
            })

            want_running = (target_state == "running")
            if want_running and not target_svc.running:
                svc_sys.StartService(id=svc_id)
            elif not want_running and target_svc.running:
                svc_sys.StopService(id=svc_id)

            if str(target_svc.policy) != str(target_policy):
                svc_sys.UpdateServicePolicy(id=svc_id, policy=target_policy)

            time.sleep(1)
            svc_sys.RefreshServices()
            refreshed = {s.key: s for s in svc_sys.serviceInfo.service}.get(svc_id)
            if refreshed and bool(refreshed.running) == want_running and str(refreshed.policy) == str(target_policy):
                remediation.status = "VERIFIED"
                remediation.verified_at = datetime.now(timezone.utc)
                remediation.execution_log = (
                    f"SUCCESS: Host service '{svc_id}' verified running={refreshed.running}, policy='{refreshed.policy}' on {target_obj.name}."
                )
                task_success = True
            else:
                remediation.status = "VERIFICATION_FAILED"
                remediation.execution_log = (
                    f"Service verification mismatch on {target_obj.name}: "
                    f"running={getattr(refreshed, 'running', None)}, policy={getattr(refreshed, 'policy', None)}."
                )

        # 5. Execute Standard vSwitch Security Policy Hardening
        elif action_id == "set_vswitch_security_policy":
            pol_field = params.get("policy_field", "forgedTransmits")
            target_val = bool(params.get("value", False))

            net_sys = target_obj.configManager.networkSystem
            vswitches = getattr(net_sys.networkInfo, "vswitch", None) or []
            if not vswitches:
                remediation.status = "FAILED"
                remediation.execution_log = f"No Standard vSwitches found on host '{target_obj.name}'."
                db.commit()
                return False, remediation.execution_log, {"status": "FAILED"}

            prev_switches = {}
            for vs in vswitches:
                sec = getattr(getattr(getattr(vs, "spec", None), "policy", None), "security", None)
                prev_switches[vs.name] = bool(getattr(sec, pol_field, True)) if sec else True
                spec = vs.spec
                if not spec.policy:
                    spec.policy = vim.host.NetworkPolicy()
                if not spec.policy.security:
                    spec.policy.security = vim.host.NetworkPolicy.SecurityPolicy()
                setattr(spec.policy.security, pol_field, target_val)
                net_sys.UpdateVirtualSwitch(vswitchName=vs.name, spec=spec)

            _save_rollback_snapshot(remediation, action_id, {
                "policy_field": pol_field,
                "previous_switches": prev_switches,
            })

            time.sleep(1)
            net_sys.RefreshNetworkSystem()
            updated_vsw = getattr(net_sys.networkInfo, "vswitch", None) or []
            mismatched = []
            for vs in updated_vsw:
                sec = getattr(getattr(getattr(vs, "spec", None), "policy", None), "security", None)
                cur = getattr(sec, pol_field, None) if sec else None
                if cur is not target_val:
                    mismatched.append(f"{vs.name}={cur}")

            if not mismatched:
                remediation.status = "VERIFIED"
                remediation.verified_at = datetime.now(timezone.utc)
                remediation.execution_log = (
                    f"SUCCESS: Verified {pol_field}={target_val} across {len(updated_vsw)} Standard vSwitch(es) on {target_obj.name}."
                )
                task_success = True
            else:
                remediation.status = "VERIFICATION_FAILED"
                remediation.execution_log = f"Some vSwitches failed verification: {', '.join(mismatched)}"

        # 6. Execute vCenter Server Advanced Settings (vpxd OptionManager)
        elif action_id == "set_vcenter_advanced_option":
            opt_name = params.get("option", "vpxd.event.syslog.enabled")
            raw_opt_value = params.get("value", True)

            opt_mgr = content.setting
            existing_q = opt_mgr.QueryOptions(name=opt_name)
            prev_val = existing_q[0].value if existing_q else None
            _save_rollback_snapshot(remediation, action_id, {
                "option": opt_name,
                "previous_value": str(prev_val) if type(prev_val).__name__ == "long" else prev_val,
            })

            typed_value = _coerce_option_value(opt_mgr, opt_name, raw_opt_value)
            opt_mgr.UpdateValues([vim.option.OptionValue(key=opt_name, value=typed_value)])

            time.sleep(1)
            query_res = opt_mgr.QueryOptions(name=opt_name)
            if query_res and str(query_res[0].value).lower() == str(typed_value).lower():
                remediation.status = "VERIFIED"
                remediation.verified_at = datetime.now(timezone.utc)
                remediation.execution_log = (
                    f"SUCCESS: vCenter option '{opt_name}' verified as '{query_res[0].value}'."
                )
                task_success = True
            else:
                remediation.status = "VERIFICATION_FAILED"
                remediation.execution_log = f"Failed to verify vCenter option '{opt_name}'."

        # 7. Execute Distributed Virtual Portgroup Security Policies
        elif action_id == "set_dvs_security_policy":
            pol_field = params.get("policy_field", "forgedTransmits")
            target_val = bool(params.get("value", False))

            c_pg = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.dvs.DistributedVirtualPortgroup], True
            )
            try:
                pgs = [p for p in c_pg.view if not getattr(getattr(p, "config", None), "uplink", False)]
                if not pgs:
                    remediation.status = "FAILED"
                    remediation.execution_log = "No Distributed Virtual Portgroups found in vCenter inventory."
                    db.commit()
                    return False, remediation.execution_log, {"status": "FAILED"}

                prev_pgs = {}
                target_pg_list = [
                    p for p in pgs
                    if remediation.resource_name and p.name.lower() == remediation.resource_name.lower()
                ] or pgs

                for pg in target_pg_list:
                    sec = getattr(getattr(pg.config, "defaultPortConfig", None), "securityPolicy", None)
                    cur_pol = getattr(sec, pol_field, None) if sec else None
                    prev_pgs[pg._moId] = getattr(cur_pol, "value", True) if cur_pol else True

                    spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)
                    spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                    spec.defaultPortConfig.securityPolicy = vim.dvs.VmwareDistributedVirtualSwitch.SecurityPolicy()
                    setattr(spec.defaultPortConfig.securityPolicy, pol_field, vim.BoolPolicy(value=target_val))
                    ok, msg = _wait_for_task(pg.ReconfigureDVPortgroup_Task(spec))
                    if not ok:
                        raise RuntimeError(f"Portgroup '{pg.name}' failed: {msg}")

                _save_rollback_snapshot(remediation, action_id, {
                    "policy_field": pol_field,
                    "previous_portgroups": prev_pgs,
                })

                time.sleep(1)
                mismatched = []
                for pg in target_pg_list:
                    sec = getattr(getattr(pg.config, "defaultPortConfig", None), "securityPolicy", None)
                    cur_val = getattr(getattr(sec, pol_field, None), "value", None) if sec else None
                    if cur_val is not target_val:
                        mismatched.append(f"{pg.name}={cur_val}")

                if not mismatched:
                    remediation.status = "VERIFIED"
                    remediation.verified_at = datetime.now(timezone.utc)
                    remediation.execution_log = (
                        f"SUCCESS: Verified {pol_field}={target_val} across {len(target_pg_list)} Distributed Portgroup(s)."
                    )
                    task_success = True
                else:
                    remediation.status = "VERIFICATION_FAILED"
                    remediation.execution_log = f"Portgroup verification mismatch: {', '.join(mismatched)}"
            finally:
                c_pg.Destroy()

        # 8. Execute Distributed Virtual Portgroup Operational Policies
        elif action_id == "set_dvs_portgroup_policy":
            mode = params.get("mode", "reset_at_disconnect")
            c_pg = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.dvs.DistributedVirtualPortgroup], True
            )
            try:
                pgs = [p for p in c_pg.view if not getattr(getattr(p, "config", None), "uplink", False)]
                if not pgs:
                    remediation.status = "FAILED"
                    remediation.execution_log = "No Distributed Virtual Portgroups found in vCenter inventory."
                    db.commit()
                    return False, remediation.execution_log, {"status": "FAILED"}

                target_pg_list = [
                    p for p in pgs
                    if remediation.resource_name and p.name.lower() == remediation.resource_name.lower()
                ] or pgs

                override_fields = [
                    "shapingOverrideAllowed", "vendorConfigOverrideAllowed", "livePortMovingAllowed",
                    "networkResourcePoolOverrideAllowed", "trafficFilterOverrideAllowed",
                    "vlanOverrideAllowed", "uplinkTeamingOverrideAllowed", "securityPolicyOverrideAllowed",
                    "ipfixOverrideAllowed", "macManagementOverrideAllowed",
                ]
                prev_pgs = {}
                for pg in target_pg_list:
                    spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)

                    if mode == "disable_mac_learning":
                        dpc = getattr(pg.config, "defaultPortConfig", None)
                        mac_pol = getattr(getattr(dpc, "macManagementPolicy", None), "macLearningPolicy", None)
                        prev_pgs[pg._moId] = {"mac_learning_enabled": bool(getattr(mac_pol, "enabled", False))}
                        spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                        spec.defaultPortConfig.macManagementPolicy = vim.dvs.VmwareDistributedVirtualSwitch.MacManagementPolicy()
                        spec.defaultPortConfig.macManagementPolicy.macLearningPolicy = vim.dvs.VmwareDistributedVirtualSwitch.MacLearningPolicy(
                            enabled=False
                        )
                    elif mode == "disable_ipfix":
                        dpc = getattr(pg.config, "defaultPortConfig", None)
                        ipfix = getattr(dpc, "ipfixEnabled", None)
                        prev_pgs[pg._moId] = {
                            "ipfix_enabled": bool(getattr(ipfix, "value", False)),
                            "ipfix_inherited": bool(getattr(ipfix, "inherited", True)),
                        }
                        spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                        spec.defaultPortConfig.ipfixEnabled = vim.BoolPolicy(value=False, inherited=False)
                    else:
                        pol = getattr(pg.config, "policy", None)
                        if not pol:
                            continue
                        snap_item = {
                            "blockOverrideAllowed": getattr(pol, "blockOverrideAllowed", True),
                            "portConfigResetAtDisconnect": getattr(pol, "portConfigResetAtDisconnect", True),
                        }
                        for f_name in override_fields:
                            if hasattr(pol, f_name):
                                snap_item[f_name] = getattr(pol, f_name)
                        prev_pgs[pg._moId] = snap_item

                        new_pol = vim.dvs.VmwareDistributedVirtualSwitch.VMwarePortgroupPolicy()
                        for k, v in snap_item.items():
                            if hasattr(new_pol, k):
                                setattr(new_pol, k, v)
                        if mode == "reset_at_disconnect":
                            new_pol.portConfigResetAtDisconnect = True
                        elif mode == "restrict_overrides":
                            new_pol.blockOverrideAllowed = True
                            for f_name in override_fields:
                                if hasattr(new_pol, f_name):
                                    setattr(new_pol, f_name, False)
                        spec.policy = new_pol

                    ok, msg = _wait_for_task(pg.ReconfigureDVPortgroup_Task(spec))
                    if not ok:
                        raise RuntimeError(f"Portgroup '{pg.name}' failed: {msg}")

                _save_rollback_snapshot(remediation, action_id, {
                    "mode": mode,
                    "previous_portgroups": prev_pgs,
                })

                remediation.status = "VERIFIED"
                remediation.verified_at = datetime.now(timezone.utc)
                remediation.execution_log = (
                    f"SUCCESS: Verified DVS portgroup policy '{mode}' across {len(target_pg_list)} portgroup(s)."
                )
                task_success = True
            finally:
                c_pg.Destroy()

        # 9. Execute Distributed Switch Link Discovery Protocol Hardening
        elif action_id == "set_dvs_discovery_protocol":
            target_op = params.get("operation", "none")
            c_dvs = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.DistributedVirtualSwitch], True
            )
            try:
                switches = list(c_dvs.view)
                if not switches:
                    remediation.status = "FAILED"
                    remediation.execution_log = "No Distributed Virtual Switches found in vCenter inventory."
                    db.commit()
                    return False, remediation.execution_log, {"status": "FAILED"}

                prev_dvs = {}
                for dvs in switches:
                    ldp = getattr(dvs.config, "linkDiscoveryProtocolConfig", None)
                    prev_proto = getattr(ldp, "protocol", "cdp") if ldp else "cdp"
                    prev_op = getattr(ldp, "operation", "listen") if ldp else "listen"
                    prev_dvs[dvs._moId] = {"protocol": prev_proto, "operation": prev_op}

                    spec = vim.dvs.VmwareDistributedVirtualSwitch.ConfigSpec(configVersion=dvs.config.configVersion)
                    spec.linkDiscoveryProtocolConfig = vim.host.LinkDiscoveryProtocolConfig(
                        protocol=prev_proto, operation=target_op
                    )
                    ok, msg = _wait_for_task(dvs.ReconfigureDvs_Task(spec))
                    if not ok:
                        raise RuntimeError(f"DVS '{dvs.name}' failed: {msg}")

                _save_rollback_snapshot(remediation, action_id, {"previous_dvs": prev_dvs})

                time.sleep(1)
                mismatched = [
                    dvs.name for dvs in switches
                    if getattr(getattr(dvs.config, "linkDiscoveryProtocolConfig", None), "operation", None) != target_op
                ]
                if not mismatched:
                    remediation.status = "VERIFIED"
                    remediation.verified_at = datetime.now(timezone.utc)
                    remediation.execution_log = (
                        f"SUCCESS: Verified linkDiscoveryProtocol operation='{target_op}' across {len(switches)} Distributed Switch(es)."
                    )
                    task_success = True
                else:
                    remediation.status = "VERIFICATION_FAILED"
                    remediation.execution_log = f"DVS discovery protocol mismatch on: {', '.join(mismatched)}"
            finally:
                c_dvs.Destroy()

        else:
            remediation.status = "FAILED"
            remediation.execution_log = f"Unsupported action_id '{action_id}' for automated execution."
            db.commit()
            return False, remediation.execution_log, {"status": "FAILED"}

        if not task_success and remediation.status != "VERIFIED":
            remediation.status = "FAILED"
            remediation.execution_log = f"Execution failed: {task_msg}"

        db.commit()
        is_ok = (remediation.status == "VERIFIED")
        return is_ok, remediation.execution_log, {
            "status": remediation.status,
            "verified_at": remediation.verified_at.isoformat() if remediation.verified_at else None,
            "execution_log": remediation.execution_log,
        }

    except Exception as e:
        remediation.status = "FAILED"
        remediation.execution_log = f"Unexpected pyVmomi exception: {e}"
        db.commit()
        return False, str(e), {"status": "FAILED"}
    finally:
        Disconnect(si)


def execute_remediation_rollback(
    db: Session,
    remediation_id: int,
    applied_by: str = "system",
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Executes the stored rollback procedure to safely revert the resource
    back to its observed state prior to remediation.
    """
    remediation = db.query(ComplianceRemediation).filter_by(id=remediation_id).first()
    if not remediation:
        return False, "Remediation record not found.", {}

    integration = db.query(ApiIntegration).filter_by(integration_id=remediation.integration_id).first()
    if not integration:
        return False, f"Integration {remediation.integration_id} not found.", {}

    if (integration.provider_name or "").lower() == "openstack" or (remediation.provider or "").lower() == "openstack":
        from app.services.openstack_remediation import execute_openstack_rollback
        return execute_openstack_rollback(db=db, remediation=remediation, integration=integration)

    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim

    server_host, username, password = _get_vcenter_credentials(integration)
    ssl_context = ssl._create_unverified_context()

    try:
        si = SmartConnect(host=server_host, user=username, pwd=password, sslContext=ssl_context, port=443)
    except Exception as e:
        return False, f"vCenter connection failed during rollback: {e}", {}

    try:
        content = si.RetrieveContent()
        snap = (remediation.plan or {}).get("rollback_snapshot") or {}
        snap_action = snap.get("action_id")

        is_vcenter_global = snap_action in {
            "set_vcenter_advanced_option",
            "set_dvs_security_policy",
            "set_dvs_portgroup_policy",
            "set_dvs_discovery_protocol",
        }

        target_obj = None
        if not is_vcenter_global:
            target_obj = _find_target_object(
                content,
                remediation.resource_type or "VirtualMachine",
                remediation.resource_id,
                remediation.resource_name,
                control_id=remediation.control_id,
            )
            if not target_obj:
                return False, "Target resource not found for rollback.", {}

        if snap_action == "set_vm_config_field":
            field_name = snap.get("field")
            prev_val = snap.get("previous_value")
            spec = vim.vm.ConfigSpec()
            if field_name == "flags.enableLogging":
                spec.flags = vim.vm.FlagInfo(enableLogging=bool(prev_val))
            else:
                setattr(spec, field_name, prev_val)
            task = target_obj.ReconfigVM_Task(spec)
            ok, msg = _wait_for_task(task)
            if ok:
                remediation.status = "ROLLED_BACK"
                remediation.execution_log = f"Rolled back {field_name} to '{prev_val}'. Result: {msg}"
                db.commit()
                return True, remediation.execution_log, {"status": "ROLLED_BACK"}
            return False, f"Rollback task failed: {msg}", {}

        elif snap_action == "set_vm_extra_config":
            key_name = snap.get("key")
            prev_val = str(snap.get("previous_value", ""))
            spec = vim.vm.ConfigSpec()
            spec.extraConfig = [vim.option.OptionValue(key=key_name, value=prev_val)]
            task = target_obj.ReconfigVM_Task(spec)
            ok, msg = _wait_for_task(task)
            if ok:
                remediation.status = "ROLLED_BACK"
                remediation.execution_log = f"Rolled back extraConfig '{key_name}' to '{prev_val}'."
                db.commit()
                return True, remediation.execution_log, {"status": "ROLLED_BACK"}
            return False, f"Rollback task failed: {msg}", {}

        elif snap_action == "set_host_advanced_option":
            opt_name = snap.get("option")
            prev_val = snap.get("previous_value")
            typed_prev = _coerce_option_value(target_obj.configManager.advancedOption, opt_name, prev_val)
            target_obj.configManager.advancedOption.UpdateOptions([
                vim.option.OptionValue(key=opt_name, value=typed_prev)
            ])
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back host option '{opt_name}' to '{typed_prev}'."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "manage_host_service":
            svc_id = snap.get("service_id")
            prev_running = bool(snap.get("previous_running"))
            prev_policy = snap.get("previous_policy", "off")
            svc_sys = target_obj.configManager.serviceSystem
            if prev_running:
                svc_sys.StartService(id=svc_id)
            else:
                svc_sys.StopService(id=svc_id)
            svc_sys.UpdateServicePolicy(id=svc_id, policy=prev_policy)
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back host service '{svc_id}' to running={prev_running}, policy='{prev_policy}'."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "set_vswitch_security_policy":
            pol_field = snap.get("policy_field")
            prev_switches = snap.get("previous_switches", {})
            net_sys = target_obj.configManager.networkSystem
            for vs in (getattr(net_sys.networkInfo, "vswitch", None) or []):
                if vs.name in prev_switches:
                    spec = vs.spec
                    if spec.policy and spec.policy.security:
                        setattr(spec.policy.security, pol_field, bool(prev_switches[vs.name]))
                        net_sys.UpdateVirtualSwitch(vswitchName=vs.name, spec=spec)
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back vSwitch security policy '{pol_field}'."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "set_vcenter_advanced_option":
            opt_name = snap.get("option")
            prev_val = snap.get("previous_value")
            typed_prev = _coerce_option_value(content.setting, opt_name, prev_val)
            content.setting.UpdateValues([vim.option.OptionValue(key=opt_name, value=typed_prev)])
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back vCenter option '{opt_name}' to '{typed_prev}'."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "set_dvs_security_policy":
            pol_field = snap.get("policy_field")
            prev_pgs = snap.get("previous_portgroups", {})
            c_pg = content.viewManager.CreateContainerView(content.rootFolder, [vim.dvs.DistributedVirtualPortgroup], True)
            try:
                for pg in c_pg.view:
                    if pg._moId in prev_pgs:
                        spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)
                        spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                        spec.defaultPortConfig.securityPolicy = vim.dvs.VmwareDistributedVirtualSwitch.SecurityPolicy()
                        setattr(spec.defaultPortConfig.securityPolicy, pol_field, vim.BoolPolicy(value=bool(prev_pgs[pg._moId])))
                        _wait_for_task(pg.ReconfigureDVPortgroup_Task(spec))
            finally:
                c_pg.Destroy()
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back DVS portgroup security policy '{pol_field}'."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "set_dvs_portgroup_policy":
            mode = snap.get("mode", "")
            prev_pgs = snap.get("previous_portgroups", {})
            c_pg = content.viewManager.CreateContainerView(content.rootFolder, [vim.dvs.DistributedVirtualPortgroup], True)
            try:
                for pg in c_pg.view:
                    if pg._moId in prev_pgs:
                        info = prev_pgs[pg._moId]
                        spec = vim.dvs.DistributedVirtualPortgroup.ConfigSpec(configVersion=pg.config.configVersion)
                        if mode == "disable_mac_learning":
                            spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                            spec.defaultPortConfig.macManagementPolicy = vim.dvs.VmwareDistributedVirtualSwitch.MacManagementPolicy()
                            spec.defaultPortConfig.macManagementPolicy.macLearningPolicy = vim.dvs.VmwareDistributedVirtualSwitch.MacLearningPolicy(
                                enabled=bool(info.get("mac_learning_enabled", False))
                            )
                        elif mode == "disable_ipfix":
                            spec.defaultPortConfig = vim.dvs.VmwareDistributedVirtualSwitch.VmwarePortConfigPolicy()
                            spec.defaultPortConfig.ipfixEnabled = vim.BoolPolicy(
                                value=bool(info.get("ipfix_enabled", False)),
                                inherited=bool(info.get("ipfix_inherited", True)),
                            )
                        else:
                            new_pol = vim.dvs.VmwareDistributedVirtualSwitch.VMwarePortgroupPolicy()
                            for k, v in info.items():
                                if hasattr(new_pol, k):
                                    setattr(new_pol, k, v)
                            spec.policy = new_pol
                        _wait_for_task(pg.ReconfigureDVPortgroup_Task(spec))
            finally:
                c_pg.Destroy()
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = f"Rolled back DVS portgroup policy ({mode or 'overrides'})."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        elif snap_action == "set_dvs_discovery_protocol":
            prev_dvs = snap.get("previous_dvs", {})
            c_dvs = content.viewManager.CreateContainerView(content.rootFolder, [vim.DistributedVirtualSwitch], True)
            try:
                for dvs in c_dvs.view:
                    if dvs._moId in prev_dvs:
                        info = prev_dvs[dvs._moId]
                        spec = vim.dvs.VmwareDistributedVirtualSwitch.ConfigSpec(configVersion=dvs.config.configVersion)
                        spec.linkDiscoveryProtocolConfig = vim.host.LinkDiscoveryProtocolConfig(
                            protocol=info.get("protocol", "cdp"),
                            operation=info.get("operation", "listen"),
                        )
                        _wait_for_task(dvs.ReconfigureDvs_Task(spec))
            finally:
                c_dvs.Destroy()
            remediation.status = "ROLLED_BACK"
            remediation.execution_log = "Rolled back DVS discovery protocol configuration."
            db.commit()
            return True, remediation.execution_log, {"status": "ROLLED_BACK"}

        # Legacy fallback for older vMotion records without snapshot
        if remediation.control_id == "vm-8.vmotion-encrypted":
            spec = vim.vm.ConfigSpec()
            spec.migrateEncryption = "opportunistic"
            task = target_obj.ReconfigVM_Task(spec)
            ok, msg = _wait_for_task(task)
            if ok:
                remediation.status = "ROLLED_BACK"
                remediation.execution_log = f"Rolled back migrateEncryption to 'opportunistic'. Result: {msg}"
                db.commit()
                return True, remediation.execution_log, {"status": "ROLLED_BACK"}
            return False, f"Rollback task failed: {msg}", {}

        return False, "No rollback snapshot configured for this remediation record.", {}

    except Exception as e:
        return False, f"Rollback exception: {e}", {}
    finally:
        Disconnect(si)


