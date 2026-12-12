import os
import hashlib
import yaml
from typing import Dict, Any, Tuple
from sqlalchemy.orm import Session
from app.config import settings
from app.db.models import KBEntry
from app.db.schemas import KBEntrySchema


def _calculate_content_hash(content: bytes) -> str:
    """Calculates SHA-256 hash of raw file bytes to detect file modifications."""
    return hashlib.sha256(content).hexdigest()


def sync_kb_entries(db: Session) -> Tuple[int, int]:
    """
    Scans the local `knowledge_base` folder recursively, parses YAML remediation entries,
    validates them against KBEntrySchema, and upserts them into the PostgreSQL `kb_entries` table.

    Returns:
        Tuple[int, int]: (inserted_count, updated_count)
    """
    kb_dir = settings.KNOWLEDGE_BASE_DIR
    if not os.path.exists(kb_dir):
        print(f"[WARN] Knowledge Base directory does not exist: {kb_dir}")
        return 0, 0

    inserted_count = 0
    updated_count = 0

    for root, _, files in os.walk(kb_dir):
        for file in files:
            if not (file.endswith(".yaml") or file.endswith(".yml")):
                continue

            file_path = os.path.join(root, file)
            try:
                with open(file_path, "rb") as f:
                    raw_bytes = f.read()

                content_hash = _calculate_content_hash(raw_bytes)
                raw_data = yaml.safe_load(raw_bytes.decode("utf-8"))

                if not isinstance(raw_data, dict):
                    print(f"[WARN] Skipping non-dict YAML file '{file_path}'")
                    continue

                # Validate against Pydantic schema
                validated = KBEntrySchema(**raw_data)

                # Check if entry already exists in DB
                existing = db.query(KBEntry).filter(
                    KBEntry.control_id == validated.control_id,
                    KBEntry.provider == validated.provider,
                    KBEntry.platform == validated.platform,
                    KBEntry.version == validated.version,
                ).first()

                review_dict = validated.review.model_dump() if validated.review else None
                review_status = validated.review.status if validated.review else "draft"

                if existing:
                    # Only update if the content has changed
                    if existing.content_hash != content_hash:
                        existing.objective = validated.objective
                        existing.resource_type = validated.resource_type
                        existing.execution = validated.execution.model_dump()
                        existing.guidance = validated.guidance.model_dump()
                        existing.review_status = review_status
                        existing.review = review_dict
                        existing.content_hash = content_hash
                        updated_count += 1
                else:
                    new_entry = KBEntry(
                        control_id=validated.control_id,
                        provider=validated.provider,
                        platform=validated.platform,
                        version=validated.version,
                        objective=validated.objective,
                        resource_type=validated.resource_type,
                        execution=validated.execution.model_dump(),
                        guidance=validated.guidance.model_dump(),
                        review_status=review_status,
                        review=review_dict,
                        content_hash=content_hash,
                    )
                    db.add(new_entry)
                    inserted_count += 1

            except Exception as e:
                print(f"[WARN] Failed to load KB entry from '{file_path}': {e}")

    try:
        db.commit()
        if inserted_count > 0 or updated_count > 0:
            print(f"[INFO] Synced Knowledge Base: {inserted_count} added, {updated_count} updated.")
    except Exception as e:
        db.rollback()
        print(f"[ERROR] Failed to commit Knowledge Base sync to database: {e}")

    return inserted_count, updated_count
