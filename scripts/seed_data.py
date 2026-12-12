import os
import sys

# Add project root to sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.db.init_db import init_db
from app.db.session import SessionLocal
from app.db.models import ApiIntegration, User
from app.auth.security import encrypt


def seed_sample_integration():
    db = SessionLocal()
    try:
        existing = db.query(ApiIntegration).filter(ApiIntegration.name == "Demo OpenStack Cloud").first()
        if not existing:
            first_user = db.query(User).first()
            user_id = first_user.user_id if first_user else 1

            demo_integration = ApiIntegration(
                name="Demo OpenStack Cloud",
                provider_name="openstack",
                is_change=True,
                user_id=user_id,
                auth_data={
                    "auth_url": "https://keystone.example.com:5000/v3",
                    "username": "demo_audit_user",
                    "project_name": "production",
                    "user_domain_name": "Default",
                    "project_domain_name": "Default",
                    "region_name": "RegionOne"
                },
                auth_encrypt={
                    "password": encrypt("demo_password_123")
                },
                connection_status="pending"
            )
            db.add(demo_integration)
            db.commit()
            print("[SEED] Added Demo OpenStack Cloud integration.")
    finally:
        db.close()


def seed_sample_vmware_integration():
    db = SessionLocal()
    try:
        existing = db.query(ApiIntegration).filter(ApiIntegration.name == "Demo VMware vCenter").first()
        if not existing:
            first_user = db.query(User).first()
            user_id = first_user.user_id if first_user else 1

            demo_vmware = ApiIntegration(
                name="Demo VMware vCenter",
                provider_name="vmware",
                is_change=True,
                user_id=user_id,
                auth_data={
                    "vcenter_url": "https://vcenter.example.corp/sdk",
                    "url": "https://vcenter.example.corp/sdk",
                    "username": "administrator@vsphere.local",
                },
                auth_encrypt={
                    "password": encrypt("demo_vcenter_password_123")
                },
                connection_status="pending"
            )
            db.add(demo_vmware)
            db.commit()
            print("[SEED] Added Demo VMware vCenter integration.")
    finally:
        db.close()


if __name__ == "__main__":
    print("[SCRIPT] Initializing Database & Seeding Standards...")
    init_db()
    seed_sample_integration()
    seed_sample_vmware_integration()
    print("[SUCCESS] Seeding complete!")

