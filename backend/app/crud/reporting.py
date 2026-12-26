"""CRUD operations for reports and analytics."""

from bson import ObjectId
from datetime import datetime, timedelta, timezone
from pymongo.collection import Collection

from app.core.database import db

# Phase 10 collection names.
COLLECTION_REPORTS = "reports"
COLLECTION_REPORT_FILES = "report_files"


def _to_str_id(doc: dict) -> dict:
    """Convert MongoDB _id to string id in a document copy."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    return doc


# ---------------------------------------------------------------------------
# Report CRUD
# ---------------------------------------------------------------------------

def create_report(report_data: dict) -> ObjectId:
    """Create a new report record."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    result = collection.insert_one(report_data)
    return result.inserted_id


def get_report(report_id: str):
    """Find a report by string ID."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    return collection.find_one({"_id": ObjectId(report_id)})


def get_reports_by_owner(owner_id: str):
    """List all reports owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    cursor = collection.find({"owner_id": owner_id}).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def update_report(report_id: str, update_data: dict) -> bool:
    """Update a report's metadata."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    update = {"$set": {**update_data, "updated_at": datetime.now(timezone.utc)}}
    result = collection.update_one({"_id": ObjectId(report_id)}, update)
    return result.modified_count > 0


def delete_report(report_id: str) -> bool:
    """Delete a report record."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    result = collection.delete_one({"_id": ObjectId(report_id)})
    return result.deleted_count > 0


def count_reports_by_owner(owner_id: str) -> int:
    """Count reports owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    return collection.count_documents({"owner_id": owner_id})


def count_reports_by_status(owner_id: str) -> dict:
    """Count reports grouped by status for a user."""
    collection: Collection = db.get_collection(COLLECTION_REPORTS)
    pipeline = [
        {"$match": {"owner_id": owner_id}},
        {"$group": {"_id": "$status", "count": {"$sum": 1}}},
    ]
    result = {}
    for doc in collection.aggregate(pipeline):
        result[doc["_id"]] = doc["count"]
    return result


# ---------------------------------------------------------------------------
# Vulnerability analytics helpers
# ---------------------------------------------------------------------------

def get_vulnerabilities_for_analytics(
    owner_id: str,
    days: int | None = None,
):
    """Get vulnerability records for analytics, optionally filtered by date range."""
    collection: Collection = db.get_collection("vulnerabilities")
    query: dict = {"owner_id": owner_id}
    if days is not None:
        cutoff = datetime.utcnow() - timedelta(days=days)
        query["created_at"] = {"$gte": cutoff}
    cursor = collection.find(query).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def get_assessments_for_analytics(
    owner_id: str,
    days: int | None = None,
):
    """Get assessment records for analytics, optionally filtered by date range."""
    collection: Collection = db.get_collection("assessments")
    query: dict = {"owner_id": owner_id}
    if days is not None:
        cutoff = datetime.utcnow() - timedelta(days=days)
        query["created_at"] = {"$gte": cutoff}
    cursor = collection.find(query).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]



