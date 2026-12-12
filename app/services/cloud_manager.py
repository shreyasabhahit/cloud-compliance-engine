import os
import urllib.parse
from typing import Dict, Any, List, Tuple
from app.auth.security import decrypt

# Fallback provider definitions in case database is not yet initialized
PROVIDER_FIELDS_METADATA: Dict[str, List[Dict[str, Any]]] = {
    "openstack": [
        {"name": "auth_url", "label": "Keystone Auth URL", "type": "text", "required": True, "placeholder": "https://keystone.example.com:5000/v3"},
        {"name": "username", "label": "Username", "type": "text", "required": True, "placeholder": "admin"},
        {"name": "password", "label": "Password", "type": "password", "required": True, "placeholder": "••••••••"},
        {"name": "project_name", "label": "Project / Tenant Name", "type": "text", "required": True, "placeholder": "admin"},
        {"name": "user_domain_name", "label": "User Domain Name", "type": "text", "required": False, "placeholder": "Default"},
        {"name": "project_domain_name", "label": "Project Domain Name", "type": "text", "required": False, "placeholder": "Default"},
        {"name": "region_name", "label": "Region Name", "type": "text", "required": False, "placeholder": "RegionOne"},
    ],
    "vsphere": [
        {"name": "vcenter_url", "label": "vCenter Host / URL", "type": "text", "required": True, "placeholder": "https://vcenter.example.com/sdk"},
        {"name": "username", "label": "vCenter Username", "type": "text", "required": True, "placeholder": "administrator@vsphere.local"},
        {"name": "password", "label": "vCenter Password", "type": "password", "required": True, "placeholder": "••••••••"},
    ],
    "vmware": [
        {"name": "vcenter_url", "label": "vCenter Host / URL", "type": "text", "required": True, "placeholder": "https://vcenter.example.com/sdk"},
        {"name": "username", "label": "vCenter Username", "type": "text", "required": True, "placeholder": "administrator@vsphere.local"},
        {"name": "password", "label": "vCenter Password", "type": "password", "required": True, "placeholder": "••••••••"},
    ],
    "aws": [
        {"name": "aws_access_key_id", "label": "AWS Access Key ID", "type": "text", "required": True, "placeholder": "AKIA..."},
        {"name": "aws_secret_access_key", "label": "AWS Secret Access Key", "type": "password", "required": True, "placeholder": "••••••••"},
        {"name": "region_name", "label": "Default AWS Region", "type": "text", "required": False, "placeholder": "us-east-1"},
        {"name": "aws_session_token", "label": "AWS Session Token (Optional)", "type": "password", "required": False, "placeholder": "Optional STS token"},
    ]
}


def get_providers_metadata_from_db(db) -> Dict[str, List[Dict[str, Any]]]:
    """
    Retrieves active cloud provider fields metadata directly from the database table.
    Falls back to static metadata only if the database table is unpopulated.
    """
    try:
        from app.db.models import CloudProvider
        providers = db.query(CloudProvider).filter(CloudProvider.is_active == True).order_by(CloudProvider.id.asc()).all()
        if providers:
            return {p.provider_name: (p.fields or []) for p in providers}
    except Exception:
        pass
    return PROVIDER_FIELDS_METADATA


def get_sensitive_field_names_from_db(db) -> set[str]:
    """
    Scans all cloud provider fields stored in the database and returns names of all fields that have type='password'.
    """
    sensitive = set()
    try:
        from app.db.models import CloudProvider
        providers = db.query(CloudProvider).all()
        for p in providers:
            for f in (p.fields or []):
                if f.get("type") == "password" or f.get("secret") is True:
                    name = f.get("name")
                    if name:
                        sensitive.add(name)
    except Exception:
        pass
    return sensitive


class OpenStackManager:
    """Manages OpenStack connection validation using openstacksdk."""

    def __init__(self, integration):
        self.integration = integration
        self.conn = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def close(self):
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def _get_connection(self):
        import openstack
        auth_data = self.integration.auth_data or {}
        auth_encrypt = self.integration.auth_encrypt or {}

        if auth_encrypt and "password" in auth_encrypt:
            password = decrypt(auth_encrypt["password"])
        elif "password" in auth_data:
            password = auth_data["password"]
        else:
            raise ValueError(f"Password not found for integration '{self.integration.name}'")

        auth_url = (auth_data.get("auth_url") or auth_data.get("url") or "").strip()
        if not auth_url:
            raise ValueError(f"Keystone auth_url is missing for integration '{self.integration.name}'")
        auth_url = auth_url.rstrip("/")
        if not auth_url.endswith("/v3") and not auth_url.endswith("/v2.0"):
            auth_url = f"{auth_url}/v3"

        username = (auth_data.get("username") or "").strip()
        project_name = (auth_data.get("project_name") or "").strip()
        if not username or not project_name:
            raise ValueError(
                f"OpenStack username and project_name are required for integration '{self.integration.name}'"
            )

        user_domain_name = (auth_data.get("user_domain_name") or "").strip() or "Default"
        project_domain_name = (auth_data.get("project_domain_name") or "").strip() or "Default"
        region_name = (auth_data.get("region_name") or "").strip() or None

        connect_kwargs: Dict[str, Any] = {
            "auth_url": auth_url,
            "username": username,
            "password": password,
            "project_name": project_name,
            "user_domain_name": user_domain_name,
            "project_domain_name": project_domain_name,
            "verify": False,
        }
        if region_name:
            connect_kwargs["region_name"] = region_name

        return openstack.connect(**connect_kwargs)

    def check_connection(self) -> Tuple[bool, str]:
        try:
            self.conn = self._get_connection()
            self.conn.authorize()
            auth_data = self.integration.auth_data or {}
            project_name = (auth_data.get("project_name") or "").strip() or "default"
            region = (auth_data.get("region_name") or "").strip() or self.conn.config.region_name or "default"
            service_count = None
            try:
                access = self.conn.session.auth.get_access(self.conn.session)
                if access and getattr(access, "service_catalog", None):
                    service_count = len(access.service_catalog.catalog or [])
            except Exception:
                service_count = None
            svc_note = f", catalog services: {service_count}" if service_count is not None else ""
            return True, f"OpenStack Keystone v3 authentication successful (project: {project_name}, region: {region}{svc_note})."
        except Exception as e:
            return False, f"OpenStack connection failed: {e}"


class VMwareManager:
    """Manages VMware vSphere connection validation using pyVmomi SDK."""

    def __init__(self, integration):
        self.integration = integration

    def check_connection(self) -> Tuple[bool, str]:
        auth_data = self.integration.auth_data or {}
        auth_encrypt = self.integration.auth_encrypt or {}

        if auth_encrypt and ("password" in auth_encrypt or "vcenter_password" in auth_encrypt):
            password = decrypt(auth_encrypt.get("password") or auth_encrypt.get("vcenter_password"))
        elif "password" in auth_data or "vcenter_password" in auth_data:
            password = auth_data.get("password") or auth_data.get("vcenter_password")
        else:
            return False, "vCenter password missing in integration credentials."

        vcenter_url = (
            auth_data.get("vcenter_url")
            or auth_data.get("url")
            or auth_data.get("auth_url")
        )
        if not vcenter_url:
            return False, "vCenter URL or host missing in integration credentials."

        username = auth_data.get("username") or auth_data.get("vcenter_username")
        if not username:
            return False, "vCenter username missing in integration credentials."

        server_host = vcenter_url.strip().removeprefix("https://").removeprefix("http://").split("/")[0]

        try:
            import ssl
            from pyVim.connect import SmartConnect, Disconnect

            ssl_context = ssl._create_unverified_context()
            si = SmartConnect(
                host=server_host,
                user=username,
                pwd=password,
                sslContext=ssl_context,
                port=443
            )
            try:
                content = si.RetrieveContent()
                about = content.about
                return True, f"Connected to VMware {about.fullName} (API: {about.apiVersion})"
            finally:
                Disconnect(si)
        except Exception as e:
            return False, f"VMware connection failed: {e}"


class AWSManager:
    """Manages AWS connection validation using Boto3 STS caller identity."""

    def __init__(self, integration):
        self.integration = integration

    def _create_session(self):
        import boto3
        auth_data = self.integration.auth_data or {}
        auth_encrypt = self.integration.auth_encrypt or {}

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

        session_token = auth_data.get("aws_session_token")
        region_name = auth_data.get("region_name") or auth_data.get("region", "us-east-1")

        session_kwargs = {}
        if access_key_id:
            session_kwargs["aws_access_key_id"] = access_key_id
        if secret_access_key:
            session_kwargs["aws_secret_access_key"] = secret_access_key
        if session_token:
            session_kwargs["aws_session_token"] = session_token
        if region_name:
            session_kwargs["region_name"] = region_name

        return boto3.session.Session(**session_kwargs)

    def check_connection(self) -> Tuple[bool, str]:
        try:
            session = self._create_session()
            sts = session.client("sts")
            identity = sts.get_caller_identity()
            account = identity.get("Account")
            arn = identity.get("Arn")
            return True, f"AWS connection verified. Account: {account}, ARN: {arn}"
        except Exception as e:
            return False, f"AWS connection failed: {e}"


def test_cloud_integration_connection(integration) -> Tuple[bool, str]:
    """Unified entrypoint to test connectivity for any registered cloud integration."""
    provider = (integration.provider_name or "").lower()

    if provider == "openstack":
        with OpenStackManager(integration) as mgr:
            return mgr.check_connection()
    elif provider in ["vsphere", "vmware"]:
        mgr = VMwareManager(integration)
        return mgr.check_connection()
    elif provider == "aws":
        mgr = AWSManager(integration)
        return mgr.check_connection()
    else:
        return False, f"Unsupported cloud provider: '{provider}'"

