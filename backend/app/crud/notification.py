"""MongoDB CRUD helpers for SHADOW notifications."""

from datetime import datetime, timezone
from typing import Any, Optional

from bson import ObjectId
from bson.errors import InvalidId

from app.core.database import COLLECTION_USERS, db

COLLECTION_NOTIFICATIONS = "notifications"
COLLECTION_NOTIFICATION_PREFS = "notification_preferences"

DEFAULT_PREFS: dict[str, bool] = {
    "account_alerts": True,
    "security_alerts": True,
    "assessment_alerts": True,
    "report_alerts": True,
    "remediation_alerts": True,
    "system_announcements": True,
}


def _serialize(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(doc.get("_id", "")),
        "user_id": doc.get("user_id", ""),
        "title": doc.get("title", ""),
        "message": doc.get("message", ""),
        "category": doc.get("category", "System"),
        "priority": doc.get("priority", "normal"),
        "is_read": bool(doc.get("is_read", False)),
        "created_at": (
            doc["created_at"].isoformat()
            if isinstance(doc.get("created_at"), datetime)
            else doc.get("created_at")
        ),
        "read_at": (
            doc["read_at"].isoformat()
            if isinstance(doc.get("read_at"), datetime)
            else doc.get("read_at")
        ),
        "related_resource_id": doc.get("related_resource_id"),
        "action_url": doc.get("action_url"),
    }


def create_notification(doc: dict[str, Any]) -> dict[str, Any]:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    # Prevent duplicate unread notifications with same user/title/resource
    if doc.get("related_resource_id"):
        existing = col.find_one({
            "user_id": doc["user_id"],
            "title": doc["title"],
            "related_resource_id": doc["related_resource_id"],
            "is_read": False,
        })
        if existing:
            return _serialize(existing)
    res = col.insert_one(doc)
    doc["_id"] = res.inserted_id
    return _serialize(doc)


def list_notifications(
    user_id: str,
    is_read: Optional[bool] = None,
    category: Optional[str] = None,
    skip: int = 0,
    limit: int = 25,
) -> tuple[list[dict[str, Any]], int]:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    query: dict[str, Any] = {"user_id": user_id}
    if is_read is not None:
        query["is_read"] = is_read
    if category:
        query["category"] = category
    total = col.count_documents(query)
    cursor = col.find(query).sort("created_at", -1).skip(skip).limit(limit)
    return [_serialize(d) for d in cursor], total


def count_unread(user_id: str) -> int:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    return col.count_documents({"user_id": user_id, "is_read": False})


def mark_read(notification_id: str, user_id: str) -> Optional[dict[str, Any]]:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    try:
        oid = ObjectId(notification_id)
    except (InvalidId, TypeError):
        return None
    now = datetime.now(timezone.utc)
    doc = col.find_one_and_update(
        {"_id": oid, "user_id": user_id},
        {"$set": {"is_read": True, "read_at": now}},
        return_document=True,
    )
    return _serialize(doc) if doc else None


def mark_all_read(user_id: str) -> int:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    now = datetime.now(timezone.utc)
    res = col.update_many(
        {"user_id": user_id, "is_read": False},
        {"$set": {"is_read": True, "read_at": now}},
    )
    return res.modified_count


def delete_notification(notification_id: str, user_id: str) -> bool:
    col = db.get_collection(COLLECTION_NOTIFICATIONS)
    try:
        oid = ObjectId(notification_id)
    except (InvalidId, TypeError):
        return False
    res = col.delete_one({"_id": oid, "user_id": user_id})
    return res.deleted_count > 0


def get_preferences(user_id: str) -> dict[str, bool]:
    col = db.get_collection(COLLECTION_NOTIFICATION_PREFS)
    doc = col.find_one({"user_id": user_id}, {"_id": 0, "user_id": 0})
    prefs = dict(DEFAULT_PREFS)
    if doc:
        for k in DEFAULT_PREFS:
            if k in doc:
                prefs[k] = bool(doc[k])
    return prefs


def update_preferences(user_id: str, updates: dict[str, Any]) -> dict[str, bool]:
    col = db.get_collection(COLLECTION_NOTIFICATION_PREFS)
    clean = {k: bool(v) for k, v in updates.items() if k in DEFAULT_PREFS and v is not None}
    col.update_one({"user_id": user_id}, {"$set": clean}, upsert=True)
    return get_preferences(user_id)


def list_active_user_ids() -> list[str]:
    col = db.get_collection(COLLECTION_USERS)
    return [str(doc["_id"]) for doc in col.find({"is_active": True}, {"_id": 1})]
