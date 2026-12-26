"""MongoDB CRUD helpers for SHADOW administration."""

from datetime import datetime, timezone
import re
from typing import Any, Optional

from bson import ObjectId
from bson.errors import InvalidId

from app.core.database import COLLECTION_USERS, db
from app.crud.assessment import COLLECTION_ASSESSMENTS
from app.crud.reporting import COLLECTION_REPORTS

COLLECTION_AUDIT_LOGS = "audit_logs"
COLLECTION_PLATFORM_SETTINGS = "platform_settings"

DEFAULT_PLATFORM_SETTINGS: dict[str, Any] = {
    "key": "global",
    "allow_public_registration": True,
    "guest_mode_enabled": True,
    "max_upload_size_mb": 2,
    "ai_enabled": False,
    "maintenance_banner": "",
}


def _safe_user_projection(doc: dict[str, Any]) -> dict[str, Any]:
    """Strip password hashes and secrets before returning any user record."""
    return {
        "id": str(doc.get("_id", "")),
        "username": doc.get("username", ""),
        "display_name": doc.get("display_name") or doc.get("username", ""),
        "email": doc.get("email", ""),
        "role": doc.get("role", "user"),
        "is_active": bool(doc.get("is_active", True)),
        "created_at": (
            doc["created_at"].isoformat()
            if isinstance(doc.get("created_at"), datetime)
            else doc.get("created_at")
        ),
    }


def list_users(
    search: Optional[str] = None,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    skip: int = 0,
    limit: int = 25,
) -> tuple[list[dict[str, Any]], int]:
    col = db.get_collection(COLLECTION_USERS)
    query: dict[str, Any] = {}
    if role:
        query["role"] = role
    if is_active is not None:
        query["is_active"] = is_active
    if search:
        escaped = re.escape(search[:100])
        rx = {"$regex": escaped, "$options": "i"}
        query["$or"] = [{"username": rx}, {"email": rx}, {"display_name": rx}]

    total = col.count_documents(query)
    cursor = col.find(query, {"hashed_password": 0}).sort("created_at", -1).skip(skip).limit(limit)
    return [_safe_user_projection(doc) for doc in cursor], total


def get_user_by_id(user_id: str) -> Optional[dict[str, Any]]:
    col = db.get_collection(COLLECTION_USERS)
    try:
        oid = ObjectId(user_id)
    except (InvalidId, TypeError):
        return None
    doc = col.find_one({"_id": oid}, {"hashed_password": 0})
    return _safe_user_projection(doc) if doc else None


def count_active_admins() -> int:
    col = db.get_collection(COLLECTION_USERS)
    return col.count_documents({"role": "admin", "is_active": True})


def update_user_fields(user_id: str, fields: dict[str, Any]) -> Optional[dict[str, Any]]:
    col = db.get_collection(COLLECTION_USERS)
    try:
        oid = ObjectId(user_id)
    except (InvalidId, TypeError):
        return None
    safe_fields = {k: v for k, v in fields.items() if k != "hashed_password"}
    safe_fields["updated_at"] = datetime.now(timezone.utc)
    if safe_fields.get("is_active") is False:
        safe_fields["token_version"] = safe_fields["updated_at"].isoformat()
    col.update_one({"_id": oid}, {"$set": safe_fields})
    return get_user_by_id(user_id)


def get_aggregate_counts() -> dict[str, int]:
    users = db.get_collection(COLLECTION_USERS)
    assessments = db.get_collection(COLLECTION_ASSESSMENTS)
    reports = db.get_collection(COLLECTION_REPORTS)
    return {
        "total_users": users.count_documents({}),
        "active_users": users.count_documents({"is_active": True}),
        "disabled_users": users.count_documents({"is_active": False}),
        "admins": users.count_documents({"role": "admin"}),
        "analysts": users.count_documents({"role": "analyst"}),
        "standard_users": users.count_documents({"role": "user"}),
        "total_assessments": assessments.count_documents({}),
        "total_reports": reports.count_documents({}),
    }


def write_audit_log(
    actor_id: str,
    action: str,
    actor_email: Optional[str] = None,
    target_user_id: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> str:
    col = db.get_collection(COLLECTION_AUDIT_LOGS)
    entry = {
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "target_user_id": target_user_id,
        "details": details or {},
        "created_at": datetime.now(timezone.utc),
    }
    res = col.insert_one(entry)
    return str(res.inserted_id)


def list_audit_logs(skip: int = 0, limit: int = 50) -> list[dict[str, Any]]:
    col = db.get_collection(COLLECTION_AUDIT_LOGS)
    cursor = col.find({}).sort("created_at", -1).skip(skip).limit(limit)
    results = []
    for doc in cursor:
        results.append({
            "id": str(doc.get("_id", "")),
            "actor_id": doc.get("actor_id", ""),
            "actor_email": doc.get("actor_email"),
            "action": doc.get("action", ""),
            "target_user_id": doc.get("target_user_id"),
            "details": doc.get("details", {}),
            "created_at": (
                doc["created_at"].isoformat()
                if isinstance(doc.get("created_at"), datetime)
                else str(doc.get("created_at", ""))
            ),
        })
    return results


def get_platform_settings() -> dict[str, Any]:
    col = db.get_collection(COLLECTION_PLATFORM_SETTINGS)
    doc = col.find_one({"key": "global"}, {"_id": 0})
    if not doc:
        return {k: v for k, v in DEFAULT_PLATFORM_SETTINGS.items() if k != "key"}
    merged = {k: v for k, v in DEFAULT_PLATFORM_SETTINGS.items() if k != "key"}
    merged.update({k: v for k, v in doc.items() if k != "key"})
    return merged


def update_platform_settings(updates: dict[str, Any]) -> dict[str, Any]:
    col = db.get_collection(COLLECTION_PLATFORM_SETTINGS)
    clean = {k: v for k, v in updates.items() if v is not None}
    clean["updated_at"] = datetime.now(timezone.utc)
    col.update_one({"key": "global"}, {"$set": clean}, upsert=True)
    return get_platform_settings()
