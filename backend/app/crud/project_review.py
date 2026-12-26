"""CRUD operations for project review records in MongoDB."""

from bson import ObjectId
from datetime import datetime, timezone

from app.core.database import db


COLLECTION_REVIEW_RESULTS = "review_results"


def _to_str_id(doc: dict) -> dict:
    """Convert MongoDB _id to string id in a document copy."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    return doc


def create_review_result(review_data: dict) -> ObjectId:
    """Create a new review result record."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    result = collection.insert_one(review_data)
    return result.inserted_id


def get_review_result(review_id: str):
    """Find a review result by string ID."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    return collection.find_one({"_id": ObjectId(review_id)})


def get_review_results_by_owner(owner_id: str):
    """List all review results owned by a user."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    cursor = collection.find({"owner_id": owner_id}).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def count_review_results_by_owner(owner_id: str) -> int:
    """Count review results owned by a user."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    return collection.count_documents({"owner_id": owner_id})


def delete_review_result(review_id: str) -> bool:
    """Delete a review result record."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    result = collection.delete_one({"_id": ObjectId(review_id)})
    return result.deleted_count > 0


def get_recent_review_results(limit: int = 50) -> list[dict]:
    """Get the most recent review results."""
    collection: any = db.get_collection(COLLECTION_REVIEW_RESULTS)
    cursor = collection.find().sort("created_at", -1).limit(limit)
    return [_to_str_id(doc) for doc in cursor]


def create_review_result_from_engine(review_result: dict, owner_id: str) -> ObjectId:
    """Create a review result from the engine output, adding ownership."""
    archive = review_result.get("archive", {}) or {}
    detection = review_result.get("project_detection", {}) or {}
    structure_summary = review_result.get("structure_summary", {}) or {}
    dependencies = review_result.get("dependencies", {}) or {}
    config_review = review_result.get("config_review", {}) or {}
    quality = review_result.get("quality", {}) or {}

    review_data = {
        "owner_id": owner_id,
        "archive_name": archive.get("name", ""),
        "project_type": detection.get("project_type", ""),
        "confidence": detection.get("confidence", ""),
        "file_count": archive.get("file_count", 0),
        "directory_count": structure_summary.get("directory_count", 0),
        "total_size": archive.get("extracted_size", 0),
        "total_dependencies": dependencies.get("total_count", 0),
        "production_dependencies": dependencies.get("production_count", 0),
        "development_dependencies": dependencies.get("development_count", 0),
        "config_risk_level": config_review.get("risk_level", "low"),
        "config_findings_count": len(config_review.get("findings", [])),
        "quality_score": quality.get("score", 0),
        "created_at": datetime.now(timezone.utc),
    }
    # Merge all result data
    result_dict = {**review_result, **review_data}
    inserted_id = create_review_result(result_dict)
    return inserted_id
