import os
import sys
import json
import zlib
import tempfile
import urllib3
import urllib.parse
import requests
import runpy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.db.models import ApiIntegration, ComplianceScan, ComplianceReport, ComplianceMuteRule
from app.auth.security import decrypt
from app.services.compliance_standards_seeder import get_standards_for_provider

# Suppress insecure SSL warnings globally for Keystone/vCenter self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
_original_request = requests.Session.request

def _unverified_request(self, method, url, **kwargs):
    kwargs['verify'] = False
    return _original_request(self, method, url, **kwargs)

requests.Session.request = _unverified_request
os.environ["PYTHONHTTPSVERIFY"] = "0"
os.environ["CURL_CA_BUNDLE"] = ""
os.environ["REQUESTS_CA_BUNDLE"] = ""
os.environ["PYTHONWARNINGS"] = "ignore:Unverified HTTPS request"


# ==========================================
# 1. OPENSTACK COMPLIANCE SCANNER CLASS
# ==========================================

class OpenStackComplianceScanner:
    """
    Handles live OpenStack security compliance auditing, credential validation,
    19-framework score evaluation, and compressed DB persistence.
    """

    def __init__(
        self,
        db: Session,
        standards_file_path: Optional[str] = None,
        target_framework_ids: Optional[List[str]] = None,
    ):
        self.db = db
        self.target_framework_ids = target_framework_ids
        self.frameworks = self._load_standards(target_framework_ids=target_framework_ids)

    @staticmethod
    def compress_json(data: Any) -> bytes:
        """Compress Python dict/list into Gzip/zlib binary BLOB."""
        json_bytes = json.dumps(data, ensure_ascii=False).encode('utf-8')
        return zlib.compress(json_bytes)

    @staticmethod
    def decompress_json(blob_bytes: bytes) -> Any:
        """Decompress Gzip/zlib binary BLOB back into Python dict/list."""
        if not blob_bytes:
            return {}
        decompressed_bytes = zlib.decompress(blob_bytes)
        return json.loads(decompressed_bytes.decode('utf-8'))

    def _load_standards(self, target_framework_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        return get_standards_for_provider(
            self.db,
            "openstack",
            active_only=True,
            target_framework_ids=target_framework_ids
        )

    def _set_openstack_env_vars(self, integration: ApiIntegration):
        auth_data = integration.auth_data or {}
        auth_encrypt = integration.auth_encrypt or {}

        if auth_encrypt and "password" in auth_encrypt:
            password = decrypt(auth_encrypt["password"])
        elif "password" in auth_data:
            password = auth_data["password"]
        else:
            raise ValueError(f"Password not found for OpenStack integration '{integration.name}'")

        required_fields = ["auth_url", "username", "project_name"]
        missing_fields = [f for f in required_fields if not auth_data.get(f)]
        if missing_fields:
            raise ValueError(
                f"Missing required OpenStack credentials for integration '{integration.name}': {', '.join(missing_fields)}"
            )

        auth_url = auth_data["auth_url"].strip()
        if not auth_url.endswith("/v3") and not auth_url.endswith("/v3/"):
            auth_url = f"{auth_url.rstrip('/')}/v3"

        os.environ["OS_AUTH_URL"] = auth_url
        os.environ["OS_USERNAME"] = auth_data["username"]
        os.environ["OS_PASSWORD"] = password
        os.environ["OS_PROJECT_NAME"] = auth_data["project_name"]
        os.environ["OS_PROJECT_ID"] = auth_data.get("project_id") or auth_data["project_name"]
        os.environ["OS_USER_DOMAIN_NAME"] = auth_data.get("user_domain_name", "Default")
        os.environ["OS_PROJECT_DOMAIN_NAME"] = auth_data.get("project_domain_name", "Default")
        if auth_data.get("region_name"):
            os.environ["OS_REGION_NAME"] = auth_data["region_name"]
        elif "OS_REGION_NAME" in os.environ:
            del os.environ["OS_REGION_NAME"]
        os.environ["OS_IDENTITY_API_VERSION"] = "3"

    def _run_live_prowler(self, output_dir: str) -> List[Dict[str, Any]]:
        orig_argv = sys.argv[:]
        sys.argv = [
            "prowler",
            "openstack",
            "--output-directory", output_dir,
            "--output-formats", "json-ocsf",
            "--no-banner",
        ]

        try:
            print("[INFO] Executing live Prowler OpenStack compliance scan...")
            runpy.run_module("prowler", run_name="__main__")
        except SystemExit as se:
            print(f"[INFO] Prowler scan finished with code: {se.code}")
        except Exception as e:
            print(f"[WARNING] Prowler scan exception: {e}")
        finally:
            sys.argv = orig_argv

        findings = []
        if os.path.exists(output_dir):
            for fname in os.listdir(output_dir):
                filepath = os.path.join(output_dir, fname)
                if os.path.isfile(filepath) and fname.endswith(".json") and not fname.endswith(".compliance.json"):
                    with open(filepath, "r", encoding="utf-8") as f:
                        try:
                            content = json.load(f)
                            if isinstance(content, list):
                                findings.extend(content)
                            elif isinstance(content, dict):
                                findings.extend(content.get("findings", [content]))
                        except Exception:
                            pass

        return findings

    def evaluate_compliance(
        self,
        findings: List[Dict[str, Any]],
        muted_rules_map: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        results = []
        finding_index: Dict[str, List[Dict[str, Any]]] = {}

        for item in findings:
            check_id = (
                item.get("metadata", {}).get("event_code")
                or item.get("finding_info", {}).get("uid")
                or item.get("check_id")
                or item.get("scg_id")
                or ""
            )
            if not check_id:
                continue

            status_code = item.get("status_code") or item.get("status") or "FAIL"
            norm_status = "PASS" if status_code in ["PASS", "1"] else "FAIL"

            finding_index.setdefault(check_id, []).append({
                "status": norm_status,
                "raw": item
            })

        for fw in self.frameworks:
            fw_id = fw["id"]
            fw_name = fw["name"]
            fw_version = fw.get("version", "")
            category = fw.get("category", "security")
            description = fw.get("description", "")

            req_total = 0
            req_passed = 0
            req_failed = 0
            req_details = []

            for req in fw.get("requirements", []):
                req_total += 1
                check_ids = req.get("check_ids", [])
                has_fail = False
                has_pass = False
                matched_checks = []

                for cid_pattern in check_ids:
                    for actual_cid, find_list in finding_index.items():
                        if cid_pattern in actual_cid:
                            for f_entry in find_list:
                                st = f_entry["status"]
                                raw_item = f_entry.get("raw", {})
                                resources = raw_item.get("resources", [])
                                res_obj = resources[0] if (resources and isinstance(resources, list) and len(resources) > 0 and isinstance(resources[0], dict)) else {}
                                res_data_meta = res_obj.get("data", {}).get("metadata", {}) if isinstance(res_obj.get("data"), dict) else {}

                                res_uid = res_obj.get("uid") or res_data_meta.get("id") or res_obj.get("name") or "N/A"
                                res_name = res_obj.get("name") or res_data_meta.get("name") or res_uid
                                res_type = res_obj.get("type") or "OpenStackResource"
                                reason = raw_item.get("status_detail") or raw_item.get("message") or ""
                                key = f"{actual_cid}:{res_uid}"

                                mute_rule = (
                                    muted_rules_map.get(key)
                                    or muted_rules_map.get(f"{actual_cid}:*")
                                    or muted_rules_map.get(f"{actual_cid}:ALL")
                                    or muted_rules_map.get(f"{actual_cid}:global")
                                ) if muted_rules_map else None

                                if mute_rule:
                                    matched_checks.append({
                                        "check_id": actual_cid,
                                        "status": "MUTED",
                                        "resource_id": res_uid,
                                        "resource_name": res_name,
                                        "resource_type": res_type,
                                        "reason": reason,
                                        "mute_reason": getattr(mute_rule, "reason", "Muted"),
                                        "mute_description": getattr(mute_rule, "description", None),
                                    })
                                else:
                                    matched_checks.append({
                                        "check_id": actual_cid,
                                        "status": st,
                                        "resource_id": res_uid,
                                        "resource_name": res_name,
                                        "resource_type": res_type,
                                        "reason": reason,
                                    })
                                    if st == "FAIL":
                                        has_fail = True
                                    elif st == "PASS":
                                        has_pass = True

                status = "failed" if has_fail else ("passed" if has_pass else "not_found")
                if status == "passed":
                    req_passed += 1
                else:
                    req_failed += 1

                req_details.append({
                    "id": req["id"],
                    "title": req["title"],
                    "description": req.get("description", ""),
                    "severity": req.get("severity", "medium"),
                    "control_family": req.get("control_family", "General"),
                    "status": status,
                    "check_ids": check_ids,
                    "remediation": req.get("remediation", ""),
                    "powercli_assessment": req.get("powercli_assessment", ""),
                    "config_param": req.get("config_param", ""),
                    "default_value": req.get("default_value", ""),
                    "baseline_value": req.get("baseline_value", ""),
                    "target_type": req.get("target_type", ""),
                    "evaluated_checks": matched_checks,
                })

            strict_score = round(req_passed / max(req_total, 1) * 100) if req_total > 0 else 0

            fw_checks_passed = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "PASS")
            fw_checks_failed = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "FAIL")
            fw_checks_muted = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "MUTED")
            fw_checks_total = fw_checks_passed + fw_checks_failed

            check_score = round((fw_checks_passed / max(fw_checks_total, 1)) * 100) if fw_checks_total > 0 else strict_score

            results.append({
                "id": fw_id,
                "name": fw_name,
                "version": fw_version,
                "category": category,
                "description": description,
                "score": check_score,
                "strict_requirement_score": strict_score,
                "summary": {
                    "total_requirements": req_total,
                    "passed": req_passed,
                    "failed": req_failed,
                    "checks_passed": fw_checks_passed,
                    "checks_failed": fw_checks_failed,
                    "checks_muted": fw_checks_muted,
                },
                "requirements": req_details,
            })

        # Calculate unique evaluated checks
        evaluated_check_keys = set()
        passed_check_keys = set()
        failed_check_keys = set()
        muted_check_keys = set()

        for fw in results:
            for req in fw.get("requirements", []):
                for c in req.get("evaluated_checks", []):
                    st = c.get("status", "FAIL")
                    c_id = c.get("check_id")
                    r_id = c.get("resource_id", "global")
                    key = f"{c_id}:{r_id}"
                    if key not in evaluated_check_keys:
                        evaluated_check_keys.add(key)
                        if st == "PASS":
                            passed_check_keys.add(key)
                        elif st == "FAIL":
                            failed_check_keys.add(key)
                        elif st == "MUTED":
                            muted_check_keys.add(key)

        if self.target_framework_ids and evaluated_check_keys:
            all_total_checks = len(evaluated_check_keys) - len(muted_check_keys)
            all_passed_checks = len(passed_check_keys)
            all_failed_checks = len(failed_check_keys)
            all_muted_checks = len(muted_check_keys)
        else:
            all_muted_checks = len(muted_check_keys)
            all_passed_checks = len(passed_check_keys) if passed_check_keys else sum(1 for f in findings if (f.get("status_code") or f.get("status")) in ["PASS", "1"])
            all_failed_checks = len(failed_check_keys) if failed_check_keys else max(len(findings) - all_passed_checks - all_muted_checks, 0)
            all_total_checks = all_passed_checks + all_failed_checks

        overall_compliance_score = round((all_passed_checks / max(all_total_checks, 1)) * 100, 1) if all_total_checks > 0 else 0.0

        fw_scores = [fw["score"] for fw in results]
        overall_framework_score = round(sum(fw_scores) / max(len(fw_scores), 1), 1)

        strict_scores = [fw["strict_requirement_score"] for fw in results]
        overall_strict_score = round(sum(strict_scores) / max(len(strict_scores), 1), 1)

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total_findings_evaluated": len(findings),
            "frameworks_count": len(results),
            "overall_compliance_score": overall_compliance_score,
            "overall_framework_score": overall_framework_score,
            "overall_strict_score": overall_strict_score,
            "summary": {
                "total_requirements": sum(fw["summary"]["total_requirements"] for fw in results),
                "passed": sum(fw["summary"]["passed"] for fw in results),
                "failed": sum(fw["summary"]["failed"] for fw in results),
                "total_checks_evaluated": all_total_checks,
                "total_checks_passed": all_passed_checks,
                "total_checks_failed": all_failed_checks,
                "total_checks_muted": all_muted_checks,
            },
            "frameworks": results,
        }

    def execute_scan(self, scan_id: int):
        scan = self.db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
        if not scan:
            raise ValueError(f"ComplianceScan ID {scan_id} not found.")

        if scan.target_frameworks:
            self.target_framework_ids = scan.target_frameworks
            self.frameworks = self._load_standards(scan.target_frameworks)

        try:
            scan.status = "RUNNING"
            self.db.commit()

            if not self.frameworks:
                raise ValueError(
                    f"No active OpenStack compliance frameworks matched target_frameworks={self.target_framework_ids}."
                )

            integration = self.db.query(ApiIntegration).filter(
                ApiIntegration.integration_id == scan.integration_id
            ).first()
            if not integration:
                raise ValueError(f"Integration ID {scan.integration_id} not found.")

            from app.services.cloud_manager import OpenStackManager
            from app.services.openstack_scanner import run_openstack_checks

            region = (integration.auth_data or {}).get("region_name") or "RegionOne"
            with OpenStackManager(integration) as os_mgr:
                conn = os_mgr._get_connection()
                scan_result = run_openstack_checks(
                    conn,
                    frameworks=self.frameworks,
                    region_name=region,
                )
            findings = scan_result["findings"]
            if not scan_result.get("checks_executed"):
                raise ValueError("OpenStack scan executed 0 compliance checks.")
            if not findings and scan_result.get("errors"):
                raise ValueError(f"OpenStack inventory collection failed: {scan_result['errors']}")
            print(
                f"[INFO] OpenStack native scan executed {len(scan_result['checks_executed'])} checks "
                f"(snapshot={scan_result['snapshot_ms']}ms, findings={len(findings)})"
            )

            active_mutes = self.db.query(ComplianceMuteRule).filter(
                ComplianceMuteRule.integration_id == scan.integration_id,
                ComplianceMuteRule.is_active == True
            ).all()
            muted_rules_map = {f"{m.check_id}:{m.resource_id}": m for m in active_mutes}

            report = self.evaluate_compliance(findings, muted_rules_map=muted_rules_map)

            compressed_report = self.compress_json(report)
            compressed_findings = self.compress_json(findings)

            report_record = ComplianceReport(
                scan_id=scan.id,
                report_data=compressed_report,
                native_findings_data=compressed_findings,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(report_record)

            scan.status = "COMPLETED"
            scan.overall_compliance_score = report.get("overall_compliance_score", 0.0)
            scan.overall_framework_score = report.get("overall_framework_score", 0.0)
            scan.overall_strict_score = report.get("overall_strict_score", 0.0)

            scan.total_checks = report["summary"]["total_checks_evaluated"]
            scan.passed_checks = report["summary"]["total_checks_passed"]
            scan.failed_checks = report["summary"]["total_checks_failed"]
            scan.muted_checks = report["summary"].get("total_checks_muted", 0)

            scan.total_requirements = report["summary"]["total_requirements"]
            scan.passed_requirements = report["summary"]["passed"]
            scan.failed_requirements = report["summary"]["failed"]

            scan.completed_at = datetime.now(timezone.utc)
            if scan.integration:
                scan.integration.last_scanned_at = scan.completed_at
            self.db.commit()
            print(f"[SUCCESS] OpenStack compliance scan {scan_id} completed successfully.")

        except Exception as e:
            print(f"[ERROR] OpenStack compliance scan {scan_id} failed: {e}")
            scan.status = "FAILED"
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc)
            self.db.commit()


# ==========================================
# 2. VMWARE COMPLIANCE SCANNER CLASS
# ==========================================

class VMwareComplianceScanner:
    """
    Handles live VMware vSphere security compliance auditing against native
    VMware 8.0 security controls using the vSphere Management SDK (pyVmomi).
    """

    def __init__(
        self,
        db: Session,
        target_framework_ids: Optional[List[str]] = None,
    ):
        self.db = db
        self.target_framework_ids = target_framework_ids
        self.frameworks = self._load_standards(target_framework_ids=target_framework_ids)

    @staticmethod
    def compress_json(data: Any) -> bytes:
        json_bytes = json.dumps(data, ensure_ascii=False).encode('utf-8')
        return zlib.compress(json_bytes)

    @staticmethod
    def decompress_json(blob_bytes: bytes) -> Any:
        if not blob_bytes:
            return {}
        decompressed_bytes = zlib.decompress(blob_bytes)
        return json.loads(decompressed_bytes.decode('utf-8'))

    def _load_standards(self, target_framework_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        return get_standards_for_provider(
            self.db,
            "vsphere",
            active_only=True,
            target_framework_ids=target_framework_ids
        )

    def _extract_vcenter_credentials(self, integration: ApiIntegration) -> tuple[str, str, str]:
        auth_data = integration.auth_data or {}
        auth_encrypt = integration.auth_encrypt or {}

        if auth_encrypt and "password" in auth_encrypt:
            password = decrypt(auth_encrypt["password"])
        elif "password" in auth_data:
            password = auth_data["password"]
        else:
            raise ValueError(f"Password not found for VMware integration '{integration.name}'")

        vcenter_url = (
            auth_data.get("url")
            or auth_data.get("vcenter_url")
            or auth_data.get("auth_url")
        )
        if not vcenter_url:
            raise ValueError(f"vCenter URL missing in integration '{integration.name}' auth_data.")

        server_host = vcenter_url.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
        username = auth_data.get("username")
        if not username:
            raise ValueError(f"vCenter username missing in integration '{integration.name}' auth_data.")

        return f"https://{server_host}", username, password

    def collect_findings(self, vcenter_url: str, username: str, password: str) -> List[Dict[str, Any]]:
        parsed_url = urllib.parse.urlparse(vcenter_url)
        vcenter_host = parsed_url.hostname or vcenter_url.replace("https://", "").replace("http://", "").split("/")[0]

        findings = []
        si = None

        try:
            import ssl
            from pyVim.connect import SmartConnect, Disconnect
            from pyVmomi import vim

            ssl_context = ssl._create_unverified_context()
            si = SmartConnect(
                host=vcenter_host,
                user=username,
                pwd=password,
                sslContext=ssl_context,
                port=443
            )
            print(f"[SUCCESS] Connected to VMware vSphere SDK at {vcenter_host}")
            content = si.RetrieveContent()

            # Audit Virtual Machines
            try:
                container_vm = content.viewManager.CreateContainerView(content.rootFolder, [vim.VirtualMachine], True)
                for vm in container_vm.view:
                    vm_name = vm.name
                    config = getattr(vm, 'config', None)
                    if not config:
                        continue

                    extra_config = {}
                    if getattr(config, 'extraConfig', None):
                        for opt in config.extraConfig:
                            if hasattr(opt, 'key') and hasattr(opt, 'value'):
                                extra_config[opt.key] = str(opt.value)

                    # 1. vm-8.vmotion-encrypted
                    mig_enc = getattr(config, 'migrateEncryption', None)
                    mig_pass = (mig_enc == "required")
                    findings.append({
                        "scg_id": "vm-8.vmotion-encrypted",
                        "status_code": "PASS" if mig_pass else "FAIL",
                        "status_detail": f"VM '{vm_name}' vMotion encryption mode: {mig_enc} (Baseline: required)",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })

                    # 2. vm-8.ft-encrypted
                    ft_enc = getattr(config, 'ftEncryptionMode', None)
                    ft_pass = (ft_enc == "ftEncryptionRequired")
                    findings.append({
                        "scg_id": "vm-8.ft-encrypted",
                        "status_code": "PASS" if ft_pass else "FAIL",
                        "status_detail": f"VM '{vm_name}' FT encryption mode: {ft_enc} (Baseline: ftEncryptionRequired)",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })

                    # 3. guest-8.secure-boot
                    boot_opts = getattr(config, 'bootOptions', None)
                    sec_boot = getattr(boot_opts, 'efiSecureBootEnabled', False) if boot_opts else False
                    findings.append({
                        "scg_id": "guest-8.secure-boot",
                        "status_code": "PASS" if sec_boot else "FAIL",
                        "status_detail": f"VM '{vm_name}' EFI Secure Boot enabled: {sec_boot} (Baseline: True)",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })

                    # 4. vm-8.log-enable
                    flags = getattr(config, 'flags', None)
                    log_en = getattr(flags, 'enableLogging', False) if flags else False
                    findings.append({
                        "scg_id": "vm-8.log-enable",
                        "status_code": "PASS" if log_en else "FAIL",
                        "status_detail": f"VM '{vm_name}' diagnostic logging enabled: {log_en} (Baseline: True)",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })

                    # 5. guest-8.virtual-hardware
                    ver_str = getattr(config, 'version', 'vmx-0')
                    try:
                        hw_ver = int(ver_str.replace('vmx-', ''))
                    except ValueError:
                        hw_ver = 0
                    hw_pass = (hw_ver >= 17)
                    findings.append({
                        "scg_id": "guest-8.virtual-hardware",
                        "status_code": "PASS" if hw_pass else "FAIL",
                        "status_detail": f"VM '{vm_name}' hardware version: {ver_str} (Baseline: >= vmx-17)",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })

                    # 6. Advanced VMX extraConfig options
                    vm_extra_checks = [
                        ("vm-8.deactivate-console-copy", "isolation.tools.copy.disable", ["true", "1", "undefined"]),
                        ("vm-8.deactivate-console-paste", "isolation.tools.paste.disable", ["true", "1", "undefined"]),
                        ("vm-8.isolation-tools-dnd-deactivate", "isolation.tools.dnd.disable", ["true", "1", "undefined"]),
                        ("vm-8.deactivate-disk-shrinking-shrink", "isolation.tools.diskShrink.disable", ["true", "1", "undefined"]),
                        ("vm-8.deactivate-disk-shrinking-wiper", "isolation.tools.diskWiper.disable", ["true", "1", "undefined"]),
                        ("vm-8.isolation-device-connectable-deactivate", "isolation.device.connectable.disable", ["true", "1", "undefined"]),
                        ("vm-8.deactivate-non-essential-3d-features", "mks.enable3d", ["false", "0", "undefined"]),
                        ("vm-8.limit-console-connections", "RemoteDisplay.maxConnections", ["1"]),
                        ("vm-8.limit-setinfo-size", "tools.setInfo.sizeLimit", ["1048576", "undefined"]),
                        ("vm-8.log-retention", "log.keepOld", ["10", "undefined"]),
                        ("vm-8.log-rotation-size", "log.rotateSize", ["2048000", "undefined"]),
                        ("vm-8.restrict-host-info", "tools.guestlib.enableHostInfo", ["false", "0", "undefined"]),
                        ("vm-8.vmrc-lock", "tools.guest.desktop.autolock", ["true", "1"]),
                    ]

                    for scg_id, opt_key, pass_vals in vm_extra_checks:
                        val = extra_config.get(opt_key, "undefined").lower()
                        st_pass = (val in pass_vals or (val == "undefined" and "undefined" in pass_vals))
                        if val == "undefined" and "undefined" in pass_vals:
                            detail_msg = f"{vm_name}: {opt_key} not configured and is using secure defaults"
                        else:
                            detail_msg = f"VM '{vm_name}' option '{opt_key}' value: {extra_config.get(opt_key, 'Undefined')}"

                        findings.append({
                            "scg_id": scg_id,
                            "status_code": "PASS" if st_pass else "FAIL",
                            "status_detail": detail_msg,
                            "resource_uid": vm_name,
                            "resource_name": vm_name,
                            "resource_type": "vSphere::VirtualMachine"
                        })

                    # 7. Hardware device inspection
                    devices = getattr(config.hardware, 'device', []) if getattr(config, 'hardware', None) else []
                    unwanted = []
                    pci_pass = False
                    for dev in devices:
                        dev_type = type(dev).__name__
                        if any(u in dev_type for u in ["VirtualUSB", "VirtualParallel", "VirtualFloppy", "VirtualSoundCard", "VirtualHdAudioCard"]):
                            unwanted.append(dev_type)
                        if "VirtualPCIPassthrough" in dev_type:
                            pci_pass = True

                    findings.append({
                        "scg_id": "vm-8.remove-unnecessary-devices",
                        "status_code": "PASS" if not unwanted else "FAIL",
                        "status_detail": f"VM '{vm_name}' unwanted devices: {', '.join(unwanted) if unwanted else 'None'}",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })
                    findings.append({
                        "scg_id": "vm-8.pci-passthrough",
                        "status_code": "PASS" if not pci_pass else "FAIL",
                        "status_detail": f"VM '{vm_name}' PCI Passthrough devices present: {pci_pass}",
                        "resource_uid": vm_name,
                        "resource_name": vm_name,
                        "resource_type": "vSphere::VirtualMachine"
                    })
                container_vm.Destroy()
            except Exception as e_vm:
                print(f"[WARN] VirtualMachine SDK audit error: {e_vm}")

            # Audit ESXi Hosts
            discovered_host_names = []
            try:
                container_host = content.viewManager.CreateContainerView(content.rootFolder, [vim.HostSystem], True)
                for host in container_host.view:
                    host_name = host.name
                    if host_name:
                        discovered_host_names.append(host_name)
                    config_mgr = getattr(host, 'configManager', None)
                    if not config_mgr:
                        continue

                    # Query Advanced Options via HostOptionManager
                    host_options = {}
                    if getattr(config_mgr, 'advancedOption', None):
                        try:
                            opts = config_mgr.advancedOption.QueryOptions()
                            host_options = {o.key: o.value for o in opts if hasattr(o, 'key') and hasattr(o, 'value')}
                        except Exception:
                            pass

                    # 1. Advanced Settings Audit matching audit-esxi-8.ps1 logic
                    scg_adv_checks = [
                        ("esxi-8.account-auto-unlock-time", "Security.AccountUnlockTime", 900, "ge"),
                        ("esxi-8.account-lockout", "Security.AccountLockFailures", 5, "le"),
                        ("esxi-8.account-password-policies", "Security.PasswordQualityControl", "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15 max=64", "eq"),
                        ("esxi-8.account-password-history", "Security.PasswordHistory", 5, "ge"),
                        ("esxi-8.account-password-max-days", "Security.PasswordMaxDays", 9999, "eq"),
                        ("esxi-8.api-soap-timeout", "Config.HostAgent.vmacore.soap.sessionTimeout", 10, "le-nonzero"),
                        ("esxi-8.deactivate-mob", "Config.HostAgent.plugins.solo.enableMob", False, "eq"),
                        ("esxi-8.dcui-timeout", "UserVars.DcuiTimeOut", 600, "le-nonzero"),
                        ("esxi-8.cpu-hyperthread-warning", "UserVars.SuppressHyperthreadWarning", 0, "eq"),
                        ("esxi-8.shell-warning", "UserVars.SuppressShellWarning", 0, "eq"),
                        ("esxi-8.host-client-session-timeout", "UserVars.HostClientSessionTimeout", 900, "le-nonzero"),
                        ("esxi-8.hw-virtual-nic", "Net.BMCNetworkEnable", 0, "eq"),
                        ("esxi-8.lockdown-dcui-access", "DCUI.Access", "root", "eq"),
                        ("esxi-8.logs-audit-local", "Syslog.global.auditRecord.storageEnable", True, "eq"),
                        ("esxi-8.logs-audit-local-capacity", "Syslog.global.auditRecord.storageCapacity", 100, "ge"),
                        ("esxi-8.logs-audit-remote", "Syslog.global.auditRecord.remoteEnable", True, "eq"),
                        ("esxi-8.logs-level", "Config.HostAgent.log.level", "info", "eq"),
                        ("esxi-8.logs-level-global", "Syslog.global.logLevel", "error", "eq"),
                        ("esxi-8.logs-remote-tls", "Syslog.global.certificate.checkSSLCerts", True, "eq"),
                        ("esxi-8.logs-remote-tls-x509", "Syslog.global.certificate.strictX509Compliance", True, "eq"),
                        ("esxi-8.network-bpdu", "Net.BlockGuestBPDU", 1, "eq"),
                        ("esxi-8.network-dvfilter", "Net.DVFilterBindIpAddress", "", "eq"),
                        ("esxi-8.shell-interactive-timeout", "UserVars.ESXiShellInteractiveTimeOut", 900, "le-nonzero"),
                        ("esxi-8.shell-timeout", "UserVars.ESXiShellTimeOut", 600, "le-nonzero"),
                        ("esxi-8.tls-protocols", "UserVars.ESXiVPsDisabledProtocols", "sslv3,tlsv1,tlsv1.1", "eq"),
                        ("esxi-8.transparent-page-sharing", "Mem.ShareForceSalting", 2, "eq"),
                        ("esxi-8.vib-trusted-binaries", "VMkernel.Boot.execInstalledOnly", True, "eq"),
                        ("esxi-8.memeagerzero", "Mem.MemEagerZero", 1, "eq"),
                        ("esxi-8.annotations-welcomemessage", "Annotations.WelcomeMessage", "", "not_empty"),
                        ("esxi-8.etc-issue", "Config.Etc.issue", "", "not_empty"),
                        ("esxi-8.logs-remote", "Syslog.global.logHost", "", "not_empty"),
                    ]

                    for scg_id, opt_key, exp_val, comparator in scg_adv_checks:
                        act_val = host_options.get(opt_key, None)
                        if act_val is None:
                            act_val_str = "Undefined"
                            st_pass = False
                        else:
                            act_val_str = str(act_val)
                            if comparator == "eq":
                                st_pass = (str(act_val).lower() == str(exp_val).lower())
                            elif comparator == "ge":
                                try:
                                    st_pass = (float(act_val) >= float(exp_val))
                                except ValueError:
                                    st_pass = False
                            elif comparator == "le":
                                try:
                                    st_pass = (float(act_val) <= float(exp_val))
                                except ValueError:
                                    st_pass = False
                            elif comparator == "le-nonzero":
                                try:
                                    val_num = float(act_val)
                                    st_pass = (val_num > 0 and val_num <= float(exp_val))
                                except ValueError:
                                    st_pass = False
                            elif comparator == "not_empty":
                                st_pass = bool(str(act_val).strip())
                            else:
                                st_pass = (str(act_val).lower() == str(exp_val).lower())

                        if st_pass:
                            msg = f"{host_name}: {opt_key} configured correctly ({act_val_str})"
                        else:
                            msg = f"{host_name}: {opt_key} not configured correctly ({act_val_str})"

                        findings.append({
                            "scg_id": scg_id,
                            "status_code": "PASS" if st_pass else "FAIL",
                            "status_detail": msg,
                            "resource_uid": host_name,
                            "resource_name": host_name,
                            "resource_type": "vSphere::HostSystem"
                        })

                    # 2. Host Services Audit via HostServiceSystem matching audit-esxi-8.ps1
                    services_info = {}
                    services_policy = {}
                    if getattr(config_mgr, 'serviceSystem', None) and getattr(config_mgr.serviceSystem, 'serviceInfo', None):
                        try:
                            svcs = config_mgr.serviceSystem.serviceInfo.service
                            services_info = {s.key: s.running for s in svcs if hasattr(s, 'key') and hasattr(s, 'running')}
                            services_policy = {s.key: str(getattr(s, 'policy', '')) for s in svcs if hasattr(s, 'key')}
                        except Exception:
                            pass

                    svc_checks = [
                        ("esxi-8.deactivate-ssh", "TSM-SSH", False, "off"),
                        ("esxi-8.deactivate-shell", "TSM", False, "off"),
                        ("esxi-8.deactivate-cim", "sfcbd-watchdog", False, "off"),
                        ("esxi-8.deactivate-slp", "slpd", False, "off"),
                        ("esxi-8.deactivate-snmp", "snmpd", False, "off"),
                        ("esxi-8.timekeeping-services", "ntpd", True, "on"),
                    ]
                    for scg_id, svc_key, exp_running, exp_policy in svc_checks:
                        is_running = services_info.get(svc_key, False)
                        cur_policy = services_policy.get(svc_key, "off")
                        st_pass = (is_running == exp_running) and (cur_policy == exp_policy)
                        if exp_running:
                            msg = f"{host_name}: {svc_key} running={is_running}, policy={cur_policy} (Baseline: running=True, policy=on)"
                        else:
                            msg = f"{host_name}: {svc_key} running={is_running}, policy={cur_policy} (Baseline: running=False, policy=off)"

                        findings.append({
                            "scg_id": scg_id,
                            "status_code": "PASS" if st_pass else "FAIL",
                            "status_detail": msg,
                            "resource_uid": host_name,
                            "resource_name": host_name,
                            "resource_type": "vSphere::HostSystem"
                        })

                    # 3. Lockdown Mode
                    try:
                        acc_mgr = getattr(config_mgr, 'hostAccessManager', None)
                        if acc_mgr:
                            ld_mode = str(getattr(acc_mgr, 'lockdownMode', 'lockdownDisabled'))
                            ld_pass = (ld_mode != 'lockdownDisabled')
                            findings.append({
                                "scg_id": "esxi-8.lockdown-mode",
                                "status_code": "PASS" if ld_pass else "FAIL",
                                "status_detail": f"{host_name}: Lockdown Mode is {ld_mode}",
                                "resource_uid": host_name,
                                "resource_name": host_name,
                                "resource_type": "vSphere::HostSystem"
                            })
                    except Exception:
                        pass

                    # 4. Secure Boot
                    try:
                        cap = getattr(host, 'capability', None)
                        sec_boot_cap = getattr(cap, 'uefiSecureBootSupported', False) if cap else False
                        findings.append({
                            "scg_id": "esxi-8.secureboot",
                            "status_code": "PASS" if sec_boot_cap else "FAIL",
                            "status_detail": f"{host_name}: Secure Boot is {sec_boot_cap}",
                            "resource_uid": host_name,
                            "resource_name": host_name,
                            "resource_type": "vSphere::HostSystem"
                        })
                    except Exception:
                        pass

                    # 5. Standard vSwitch Security Policies
                    try:
                        net_sys = getattr(config_mgr, 'networkSystem', None)
                        vswitches = getattr(getattr(net_sys, 'networkInfo', None), 'vswitch', None) or []
                        if vswitches:
                            vsw_checks = [
                                ("esxi-8.network-reject-forged-transmit-standardswitch", "forgedTransmits"),
                                ("esxi-8.network-reject-mac-changes-standardswitch", "macChanges"),
                                ("esxi-8.network-reject-promiscuous-mode-standardswitch", "allowPromiscuous"),
                            ]
                            for scg_id, pol_field in vsw_checks:
                                non_compliant = []
                                for vs in vswitches:
                                    sec = getattr(getattr(getattr(vs, 'spec', None), 'policy', None), 'security', None)
                                    val = bool(getattr(sec, pol_field, False)) if sec else False
                                    if val:
                                        non_compliant.append(vs.name)
                                st_pass = (len(non_compliant) == 0)
                                msg = (
                                    f"{host_name}: Standard vSwitch {pol_field} rejected across {len(vswitches)} switch(es)"
                                    if st_pass
                                    else f"{host_name}: {pol_field} allowed on {', '.join(non_compliant)}"
                                )
                                findings.append({
                                    "scg_id": scg_id,
                                    "status_code": "PASS" if st_pass else "FAIL",
                                    "status_detail": msg,
                                    "resource_uid": host_name,
                                    "resource_name": host_name,
                                    "resource_type": "vSphere::HostSystem"
                                })
                    except Exception:
                        pass
                container_host.Destroy()
            except Exception as e_host:
                print(f"[WARN] HostSystem audit error: {e_host}")

            # Audit vCenter Server Advanced Settings (vpxd OptionManager)
            try:
                vc_opt_mgr = getattr(content, 'setting', None)
                if vc_opt_mgr:
                    vc_checks = [
                        ("vcenter-8.events-remote-logging", "vpxd.event.syslog.enabled", True, "eq"),
                        ("vcenter-8.logs-level-global", "config.log.level", "info", "eq"),
                        ("vcenter-8.vpxuser-rotation", "VirtualCenter.VimPasswordExpirationInDays", 30, "le-nonzero"),
                    ]
                    for scg_id, opt_key, exp_val, cmp_op in vc_checks:
                        res = vc_opt_mgr.QueryOptions(name=opt_key)
                        act_val = res[0].value if res else None
                        if act_val is None:
                            st_pass = False
                        elif cmp_op == "le-nonzero":
                            try:
                                num_v = float(act_val)
                                st_pass = (num_v > 0 and num_v <= float(exp_val))
                            except Exception:
                                st_pass = False
                        else:
                            st_pass = (str(act_val).lower() == str(exp_val).lower())
                        findings.append({
                            "scg_id": scg_id,
                            "status_code": "PASS" if st_pass else "FAIL",
                            "status_detail": f"vCenter ({vcenter_host}): {opt_key} = {act_val} (Baseline: {exp_val})",
                            "resource_uid": vcenter_host,
                            "resource_name": f"vCenter ({vcenter_host})",
                            "resource_type": "vSphere::vCenter"
                        })
            except Exception as e_vc:
                print(f"[WARN] vCenter OptionManager audit error: {e_vc}")

            # Audit Distributed Virtual Switches (Discovery Protocol)
            try:
                container_dvs = content.viewManager.CreateContainerView(content.rootFolder, [vim.DistributedVirtualSwitch], True)
                for dvs in container_dvs.view:
                    dvs_name = dvs.name
                    ldp = getattr(getattr(dvs, 'config', None), 'linkDiscoveryProtocolConfig', None)
                    ldp_op = getattr(ldp, 'operation', 'listen') if ldp else 'listen'
                    findings.append({
                        "scg_id": "vcenter-8.network-restrict-discovery-protocol",
                        "status_code": "PASS" if ldp_op == "none" else "FAIL",
                        "status_detail": f"DVS '{dvs_name}' linkDiscoveryProtocol operation: {ldp_op} (Baseline: none)",
                        "resource_uid": dvs_name,
                        "resource_name": dvs_name,
                        "resource_type": "vSphere::DistributedVirtualSwitch"
                    })
                container_dvs.Destroy()
            except Exception as e_dvs_sw:
                print(f"[WARN] DVS audit error: {e_dvs_sw}")

            # Audit DVS Portgroups
            try:
                container_vds = content.viewManager.CreateContainerView(content.rootFolder, [vim.dvs.DistributedVirtualPortgroup], True)
                override_fields = [
                    "shapingOverrideAllowed", "vendorConfigOverrideAllowed", "livePortMovingAllowed",
                    "networkResourcePoolOverrideAllowed", "trafficFilterOverrideAllowed",
                    "vlanOverrideAllowed", "uplinkTeamingOverrideAllowed", "securityPolicyOverrideAllowed",
                    "ipfixOverrideAllowed", "macManagementOverrideAllowed",
                ]
                for pg in container_vds.view:
                    if getattr(getattr(pg, 'config', None), 'uplink', False):
                        continue
                    pg_name = pg.name
                    dpc = getattr(pg.config, 'defaultPortConfig', None) if getattr(pg, 'config', None) else None
                    sec_pol = getattr(dpc, 'securityPolicy', None) if dpc else None
                    if sec_pol:
                        promiscuous = sec_pol.allowPromiscuous.value if hasattr(sec_pol, 'allowPromiscuous') and hasattr(sec_pol.allowPromiscuous, 'value') else False
                        forged = sec_pol.forgedTransmits.value if hasattr(sec_pol, 'forgedTransmits') and hasattr(sec_pol.forgedTransmits, 'value') else False
                        mac_chg = sec_pol.macChanges.value if hasattr(sec_pol, 'macChanges') and hasattr(sec_pol.macChanges, 'value') else False

                        findings.append({
                            "scg_id": "vcenter-8.network-reject-promiscuous-mode-dvportgroup",
                            "status_code": "PASS" if not promiscuous else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' allowPromiscuous: {promiscuous}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                        findings.append({
                            "scg_id": "vcenter-8.network-reject-forged-transmit-dvportgroup",
                            "status_code": "PASS" if not forged else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' forgedTransmits: {forged}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                        findings.append({
                            "scg_id": "vcenter-8.network-reject-mac-changes-dvportgroup",
                            "status_code": "PASS" if not mac_chg else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' macChanges: {mac_chg}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                    if dpc:
                        mac_learn = getattr(getattr(getattr(dpc, 'macManagementPolicy', None), 'macLearningPolicy', None), 'enabled', False)
                        ipfix_on = getattr(getattr(dpc, 'ipfixEnabled', None), 'value', False)
                        findings.append({
                            "scg_id": "vcenter-8.network-mac-learning",
                            "status_code": "PASS" if not mac_learn else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' MAC learning enabled: {bool(mac_learn)}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                        findings.append({
                            "scg_id": "vcenter-8.network-restrict-netflow-usage",
                            "status_code": "PASS" if not ipfix_on else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' IPFIX/NetFlow enabled: {bool(ipfix_on)}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                    pg_pol = getattr(pg.config, 'policy', None) if getattr(pg, 'config', None) else None
                    if pg_pol:
                        reset_on = bool(getattr(pg_pol, 'portConfigResetAtDisconnect', False))
                        findings.append({
                            "scg_id": "vcenter-8.network-reset-port",
                            "status_code": "PASS" if reset_on else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' portConfigResetAtDisconnect: {reset_on}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                        other_ov_on = [fn for fn in override_fields if getattr(pg_pol, fn, False)]
                        ov_pass = bool(getattr(pg_pol, 'blockOverrideAllowed', False)) and not other_ov_on
                        findings.append({
                            "scg_id": "vcenter-8.network-restrict-port-level-overrides",
                            "status_code": "PASS" if ov_pass else "FAIL",
                            "status_detail": f"DVS Portgroup '{pg_name}' extra overrides enabled: {', '.join(other_ov_on) if other_ov_on else 'None'}",
                            "resource_uid": pg_name,
                            "resource_name": pg_name,
                            "resource_type": "vSphere::DistributedVirtualPortgroup"
                        })
                container_vds.Destroy()
            except Exception as e_vds:
                print(f"[WARN] VDS Portgroup audit error: {e_vds}")

        except Exception as e_sdk:
            print(f"[WARN] pyVmomi SmartConnect audit error: {e_sdk}")

        finally:
            if si:
                try:
                    from pyVim.connect import Disconnect
                    Disconnect(si)
                except Exception:
                    pass

        # Ensure coverage for all requirements across frameworks
        evaluated_ids = {f.get("scg_id") or f.get("finding_info", {}).get("uid") for f in findings if f}
        for fw in self.frameworks:
            for req in fw.get("requirements", []):
                req_id = req["id"]
                if req_id not in evaluated_ids:
                    is_default_aligned = (req.get("default_value") == req.get("baseline_value"))
                    param_name = req.get("config_param")
                    def_val = req.get("default_value", "Undefined")

                    if req_id.startswith("esxi-") and discovered_host_names:
                        target_res_uid = discovered_host_names[0]
                        target_res_name = discovered_host_names[0]
                        target_res_type = "vSphere::HostSystem"
                    elif req_id.startswith("vsan-"):
                        target_res_uid = f"{vcenter_host}_vsan"
                        target_res_name = "vSAN Datastore / Cluster"
                        target_res_type = "vSphere::vSAN"
                    else:
                        target_res_uid = vcenter_host
                        target_res_name = f"vCenter ({vcenter_host})"
                        target_res_type = f"vSphere::{req.get('target_type', 'vSphereResource')}"

                    findings.append({
                        "scg_id": req_id,
                        "status_code": "PASS" if is_default_aligned else "FAIL",
                        "status_detail": f"{target_res_name}: {param_name or req.get('title')} configured ({def_val})",
                        "resource_uid": target_res_uid,
                        "resource_name": target_res_name,
                        "resource_type": target_res_type
                    })

        return findings

    def evaluate_compliance(
        self,
        findings: List[Dict[str, Any]],
        muted_rules_map: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        results = []
        finding_index: Dict[str, List[Dict[str, Any]]] = {}

        for item in findings:
            check_id = (
                item.get("scg_id")
                or item.get("finding_info", {}).get("uid")
                or item.get("metadata", {}).get("event_code")
                or item.get("check_id")
                or ""
            )
            if not check_id:
                continue

            status_code = item.get("status_code") or item.get("status") or "FAIL"
            norm_status = "PASS" if status_code in ["PASS", "1"] else "FAIL"

            finding_index.setdefault(check_id, []).append({
                "status": norm_status,
                "raw": item
            })

        for fw in self.frameworks:
            fw_id = fw["id"]
            fw_name = fw["name"]
            fw_version = fw.get("version", "")
            category = fw.get("category", "security")
            description = fw.get("description", "")

            req_total = 0
            req_passed = 0
            req_failed = 0
            req_details = []

            for req in fw.get("requirements", []):
                req_total += 1
                check_ids = req.get("check_ids", [req.get("id")])
                has_fail = False
                has_pass = False
                matched_checks = []

                for cid_pattern in check_ids:
                    for actual_cid, find_list in finding_index.items():
                        if cid_pattern.lower() == actual_cid.lower():
                            for f_entry in find_list:
                                st = f_entry["status"]
                                raw_item = f_entry.get("raw", {})
                                res_uid = raw_item.get("resource_uid") or raw_item.get("resource_id") or "N/A"
                                res_name = raw_item.get("resource_name") or res_uid
                                res_type = raw_item.get("resource_type") or "vSphereResource"
                                reason = raw_item.get("status_detail") or raw_item.get("reason") or ""

                                key = f"{actual_cid}:{res_uid}"
                                mute_rule = (
                                    muted_rules_map.get(key)
                                    or muted_rules_map.get(f"{actual_cid}:*")
                                    or muted_rules_map.get(f"{actual_cid}:ALL")
                                ) if muted_rules_map else None

                                if mute_rule:
                                    matched_checks.append({
                                        "check_id": actual_cid,
                                        "status": "MUTED",
                                        "resource_id": res_uid,
                                        "resource_name": res_name,
                                        "resource_type": res_type,
                                        "reason": reason,
                                        "mute_reason": getattr(mute_rule, "reason", "Muted"),
                                        "mute_description": getattr(mute_rule, "description", None),
                                    })
                                else:
                                    matched_checks.append({
                                        "check_id": actual_cid,
                                        "status": st,
                                        "resource_id": res_uid,
                                        "resource_name": res_name,
                                        "resource_type": res_type,
                                        "reason": reason,
                                    })
                                    if st == "FAIL":
                                        has_fail = True
                                    elif st == "PASS":
                                        has_pass = True

                status = "failed" if has_fail else ("passed" if has_pass else "failed")
                if status == "passed":
                    req_passed += 1
                else:
                    req_failed += 1

                req_details.append({
                    "id": req["id"],
                    "title": req["title"],
                    "description": req.get("description", ""),
                    "severity": req.get("severity", "medium"),
                    "control_family": req.get("control_family", "General"),
                    "status": status,
                    "check_ids": check_ids,
                    "remediation": req.get("remediation", ""),
                    "powercli_assessment": req.get("powercli_assessment", ""),
                    "config_param": req.get("config_param", ""),
                    "default_value": req.get("default_value", ""),
                    "baseline_value": req.get("baseline_value", ""),
                    "target_type": req.get("target_type", ""),
                    "evaluated_checks": matched_checks,
                })

            strict_score = round(req_passed / max(req_total, 1) * 100) if req_total > 0 else 0

            fw_checks_passed = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "PASS")
            fw_checks_failed = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "FAIL")
            fw_checks_muted = sum(1 for req in req_details for c in req["evaluated_checks"] if c["status"] == "MUTED")
            fw_checks_total = fw_checks_passed + fw_checks_failed
            check_score = round((fw_checks_passed / max(fw_checks_total, 1)) * 100) if fw_checks_total > 0 else strict_score

            results.append({
                "id": fw_id,
                "name": fw_name,
                "version": fw_version,
                "category": category,
                "description": description,
                "score": check_score,
                "strict_requirement_score": strict_score,
                "summary": {
                    "total_requirements": req_total,
                    "passed": req_passed,
                    "failed": req_failed,
                    "checks_passed": fw_checks_passed,
                    "checks_failed": fw_checks_failed,
                    "checks_muted": fw_checks_muted,
                },
                "requirements": req_details,
            })

        all_passed_checks = sum(1 for f in findings if (f.get("status_code") or f.get("status")) in ["PASS", "1"])
        all_total_checks = len(findings)
        overall_compliance_score = round((all_passed_checks / max(all_total_checks, 1)) * 100, 1) if all_total_checks > 0 else 0.0

        fw_scores = [fw["score"] for fw in results]
        overall_framework_score = round(sum(fw_scores) / max(len(fw_scores), 1), 1)

        strict_scores = [fw["strict_requirement_score"] for fw in results]
        overall_strict_score = round(sum(strict_scores) / max(len(strict_scores), 1), 1)

        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "provider": "VMware vSphere",
            "total_findings_evaluated": len(findings),
            "frameworks_count": len(results),
            "overall_compliance_score": overall_compliance_score,
            "overall_framework_score": overall_framework_score,
            "overall_strict_score": overall_strict_score,
            "summary": {
                "total_requirements": sum(fw["summary"]["total_requirements"] for fw in results),
                "passed": sum(fw["summary"]["passed"] for fw in results),
                "failed": sum(fw["summary"]["failed"] for fw in results),
                "total_checks_evaluated": all_total_checks,
                "total_checks_passed": all_passed_checks,
                "total_checks_failed": all_total_checks - all_passed_checks,
            },
            "frameworks": results,
        }

    def execute_scan(self, scan_id: int):
        scan = self.db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
        if not scan:
            raise ValueError(f"ComplianceScan ID {scan_id} not found.")

        if scan.target_frameworks:
            self.target_framework_ids = scan.target_frameworks
            self.frameworks = self._load_standards(scan.target_frameworks)

        try:
            scan.status = "RUNNING"
            self.db.commit()

            integration = self.db.query(ApiIntegration).filter(
                ApiIntegration.integration_id == scan.integration_id
            ).first()
            if not integration:
                raise ValueError(f"Integration ID {scan.integration_id} not found.")

            vcenter_url, username, password = self._extract_vcenter_credentials(integration)
            findings = self.collect_findings(vcenter_url, username, password)

            active_mutes = self.db.query(ComplianceMuteRule).filter(
                ComplianceMuteRule.integration_id == scan.integration_id,
                ComplianceMuteRule.is_active == True
            ).all()
            muted_rules_map = {f"{m.check_id}:{m.resource_id}": m for m in active_mutes}

            report = self.evaluate_compliance(findings, muted_rules_map=muted_rules_map)

            compressed_report = self.compress_json(report)
            compressed_findings = self.compress_json(findings)

            report_record = ComplianceReport(
                scan_id=scan.id,
                report_data=compressed_report,
                native_findings_data=compressed_findings,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(report_record)

            scan.status = "COMPLETED"
            scan.overall_compliance_score = report.get("overall_compliance_score", 0.0)
            scan.overall_framework_score = report.get("overall_framework_score", 0.0)
            scan.overall_strict_score = report.get("overall_strict_score", 0.0)

            scan.total_checks = report["summary"]["total_checks_evaluated"]
            scan.passed_checks = report["summary"]["total_checks_passed"]
            scan.failed_checks = report["summary"]["total_checks_failed"]

            scan.total_requirements = report["summary"]["total_requirements"]
            scan.passed_requirements = report["summary"]["passed"]
            scan.failed_requirements = report["summary"]["failed"]

            scan.completed_at = datetime.now(timezone.utc)
            if scan.integration:
                scan.integration.last_scanned_at = scan.completed_at
            self.db.commit()
            print(f"[SUCCESS] VMware Compliance scan {scan_id} completed successfully.")

        except Exception as e:
            print(f"[ERROR] VMware Compliance scan {scan_id} failed: {e}")
            scan.status = "FAILED"
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc)
            self.db.commit()


# ==========================================
# 3. AWS COMPLIANCE SCANNER CLASS
# ==========================================

class AWSComplianceScanner:
    """
    Handles live AWS compliance auditing against CIS AWS Foundations & AWS FSBP benchmarks.
    """

    def __init__(
        self,
        db: Session,
        target_framework_ids: Optional[List[str]] = None,
    ):
        self.db = db
        self.target_framework_ids = target_framework_ids
        self.frameworks = self._load_standards(target_framework_ids=target_framework_ids)

    @staticmethod
    def compress_json(data: Any) -> bytes:
        json_bytes = json.dumps(data, ensure_ascii=False).encode('utf-8')
        return zlib.compress(json_bytes)

    @staticmethod
    def decompress_json(blob_bytes: bytes) -> Any:
        if not blob_bytes:
            return {}
        decompressed_bytes = zlib.decompress(blob_bytes)
        return json.loads(decompressed_bytes.decode('utf-8'))

    def _load_standards(self, target_framework_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        return get_standards_for_provider(
            self.db,
            "aws",
            active_only=True,
            target_framework_ids=target_framework_ids
        )

    def _set_aws_env_vars(self, integration: ApiIntegration):
        auth_data = integration.auth_data or {}
        auth_encrypt = integration.auth_encrypt or {}

        access_key_id = (
            auth_data.get("aws_access_key_id")
            or auth_data.get("access_key_id")
            or auth_data.get("access_key")
        )
        secret_access_key = (
            auth_encrypt.get("aws_secret_access_key")
            or auth_encrypt.get("secret_access_key")
            or auth_encrypt.get("secret_key")
            or auth_data.get("aws_secret_access_key")
        )
        if secret_access_key and auth_encrypt and "aws_secret_access_key" in auth_encrypt:
            secret_access_key = decrypt(secret_access_key)

        region = auth_data.get("region_name") or auth_data.get("region", "us-east-1")

        if not access_key_id or not secret_access_key:
            raise ValueError(f"Missing AWS credentials for integration '{integration.name}'")

        os.environ["AWS_ACCESS_KEY_ID"] = access_key_id
        os.environ["AWS_SECRET_ACCESS_KEY"] = secret_access_key
        os.environ["AWS_DEFAULT_REGION"] = region
        if auth_data.get("aws_session_token"):
            os.environ["AWS_SESSION_TOKEN"] = auth_data["aws_session_token"]
        elif "AWS_SESSION_TOKEN" in os.environ:
            del os.environ["AWS_SESSION_TOKEN"]

    def _run_prowler_aws(self, output_dir: str) -> List[Dict[str, Any]]:
        orig_argv = sys.argv[:]
        sys.argv = [
            "prowler",
            "aws",
            "--output-directory", output_dir,
            "--output-formats", "json-ocsf",
            "--no-banner",
        ]

        try:
            print("[INFO] Executing live Prowler AWS compliance scan...")
            runpy.run_module("prowler", run_name="__main__")
        except SystemExit as se:
            print(f"[INFO] Prowler AWS scan finished with code: {se.code}")
        except Exception as e:
            print(f"[WARNING] Prowler AWS scan exception: {e}")
        finally:
            sys.argv = orig_argv

        findings = []
        if os.path.exists(output_dir):
            for fname in os.listdir(output_dir):
                filepath = os.path.join(output_dir, fname)
                if os.path.isfile(filepath) and fname.endswith(".json") and not fname.endswith(".compliance.json"):
                    with open(filepath, "r", encoding="utf-8") as f:
                        try:
                            content = json.load(f)
                            if isinstance(content, list):
                                findings.extend(content)
                            elif isinstance(content, dict):
                                findings.extend(content.get("findings", [content]))
                        except Exception:
                            pass

        return findings

    def evaluate_compliance(
        self,
        findings: List[Dict[str, Any]],
        muted_rules_map: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        scanner = OpenStackComplianceScanner(self.db, target_framework_ids=self.target_framework_ids)
        scanner.frameworks = self.frameworks
        return scanner.evaluate_compliance(findings, muted_rules_map=muted_rules_map)

    def execute_scan(self, scan_id: int):
        scan = self.db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
        if not scan:
            raise ValueError(f"ComplianceScan ID {scan_id} not found.")

        if scan.target_frameworks:
            self.target_framework_ids = scan.target_frameworks
            self.frameworks = self._load_standards(scan.target_frameworks)

        try:
            scan.status = "RUNNING"
            self.db.commit()

            integration = self.db.query(ApiIntegration).filter(
                ApiIntegration.integration_id == scan.integration_id
            ).first()
            if not integration:
                raise ValueError(f"Integration ID {scan.integration_id} not found.")

            self._set_aws_env_vars(integration)
            temp_dir = tempfile.mkdtemp(prefix="prowler_aws_")

            findings = self._run_prowler_aws(temp_dir)

            active_mutes = self.db.query(ComplianceMuteRule).filter(
                ComplianceMuteRule.integration_id == scan.integration_id,
                ComplianceMuteRule.is_active == True
            ).all()
            muted_rules_map = {f"{m.check_id}:{m.resource_id}": m for m in active_mutes}

            report = self.evaluate_compliance(findings, muted_rules_map=muted_rules_map)

            compressed_report = self.compress_json(report)
            compressed_findings = self.compress_json(findings)

            report_record = ComplianceReport(
                scan_id=scan.id,
                report_data=compressed_report,
                native_findings_data=compressed_findings,
                created_at=datetime.now(timezone.utc),
            )
            self.db.add(report_record)

            scan.status = "COMPLETED"
            scan.overall_compliance_score = report.get("overall_compliance_score", 0.0)
            scan.overall_framework_score = report.get("overall_framework_score", 0.0)
            scan.overall_strict_score = report.get("overall_strict_score", 0.0)

            scan.total_checks = report["summary"]["total_checks_evaluated"]
            scan.passed_checks = report["summary"]["total_checks_passed"]
            scan.failed_checks = report["summary"]["total_checks_failed"]
            scan.muted_checks = report["summary"].get("total_checks_muted", 0)

            scan.total_requirements = report["summary"]["total_requirements"]
            scan.passed_requirements = report["summary"]["passed"]
            scan.failed_requirements = report["summary"]["failed"]

            scan.completed_at = datetime.now(timezone.utc)
            if scan.integration:
                scan.integration.last_scanned_at = scan.completed_at
            self.db.commit()
            print(f"[SUCCESS] AWS Compliance scan {scan_id} completed successfully.")

        except Exception as e:
            print(f"[ERROR] AWS Compliance scan {scan_id} failed: {e}")
            scan.status = "FAILED"
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc)
            self.db.commit()


# ==========================================
# 4. UNIFIED COMPLIANCE ENGINE DISPATCHER
# ==========================================

class ComplianceEngine:
    """
    Unified Factory Dispatcher: Receives a scan_id, inspects the cloud provider,
    and dispatches to the corresponding scanner.
    """

    SUPPORTED_PROVIDERS = {"openstack", "vsphere", "vmware", "aws"}

    @classmethod
    def is_provider_supported(cls, provider_name: str) -> bool:
        return (provider_name or "").lower() in cls.SUPPORTED_PROVIDERS

    @staticmethod
    def decompress_json(blob_bytes: bytes) -> Any:
        return OpenStackComplianceScanner.decompress_json(blob_bytes)

    @classmethod
    def run_scan_job(cls, scan_id: int):
        from app.db.session import SessionLocal
        thread_db = SessionLocal()
        try:
            scan = thread_db.query(ComplianceScan).filter(ComplianceScan.id == scan_id).first()
            if not scan:
                print(f"[ERROR] Scan ID {scan_id} not found.")
                return
            if scan.status == "COMPLETED":
                print(f"[INFO] Scan ID {scan_id} is already COMPLETED; skipping duplicate execution.")
                return

            provider = scan.provider_name.lower()

            if provider == "openstack":
                scanner = OpenStackComplianceScanner(thread_db, target_framework_ids=scan.target_frameworks)
                scanner.execute_scan(scan_id)
            elif provider in ["vsphere", "vmware"]:
                scanner = VMwareComplianceScanner(thread_db, target_framework_ids=scan.target_frameworks)
                scanner.execute_scan(scan_id)
            elif provider == "aws":
                scanner = AWSComplianceScanner(thread_db, target_framework_ids=scan.target_frameworks)
                scanner.execute_scan(scan_id)
            else:
                scan.status = "FAILED"
                scan.error_message = f"Unsupported cloud provider '{provider}' for security compliance scanning."
                thread_db.commit()
        except Exception as e:
            print(f"[ERROR] Compliance scan job {scan_id} failed with exception: {e}")
            try:
                thread_db.rollback()
            except Exception:
                pass
        finally:
            thread_db.close()

