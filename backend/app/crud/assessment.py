"""CRUD operations for targets, assessments, and findings."""

from bson import ObjectId
from pymongo.collection import Collection

from app.core.database import (
    COLLECTION_USERS,
    COLLECTION_PROJECTS,
    COLLECTION_SCANS,
    COLLECTION_VULNERABILITIES,
    COLLECTION_EVIDENCE,
    COLLECTION_SCAN_HISTORY,
    db,
)
from app.models.assessment import (
    AssessmentStatus,
    Severity,
)

# Phase 5 collection names (using existing Phase 2 collection constants
# where semantically appropriate, plus new ones).
COLLECTION_TARGETS = "targets"
COLLECTION_ASSESSMENTS = "assessments"
COLLECTION_FINDINGS = "findings"


def _to_str_id(doc: dict) -> dict:
    """Convert MongoDB _id to string id in a document copy."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    return doc


# ---------------------------------------------------------------------------
# Target CRUD
# ---------------------------------------------------------------------------

def create_target(target_data: dict) -> ObjectId:
    """Register a new assessment target."""
    collection: Collection = db.get_collection(COLLECTION_TARGETS)
    result = collection.insert_one(target_data)
    return result.inserted_id


def get_target(target_id: str):
    """Find a target by string ID."""
    collection: Collection = db.get_collection(COLLECTION_TARGETS)
    return collection.find_one({"_id": ObjectId(target_id)})


def get_targets_by_owner(owner_id: str):
    """List all targets owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_TARGETS)
    cursor = collection.find({"owner_id": owner_id})
    return [_to_str_id(doc) for doc in cursor]


def delete_target(target_id: str) -> bool:
    """Delete a target and its associated assessments/findings."""
    collection: Collection = db.get_collection(COLLECTION_TARGETS)
    result = collection.delete_one({"_id": ObjectId(target_id)})
    return result.deleted_count > 0


# ---------------------------------------------------------------------------
# Assessment CRUD
# ---------------------------------------------------------------------------

def create_assessment(assessment_data: dict) -> ObjectId:
    """Create a new assessment record."""
    collection: Collection = db.get_collection(COLLECTION_ASSESSMENTS)
    result = collection.insert_one(assessment_data)
    return result.inserted_id


def get_assessment(assessment_id: str):
    """Find an assessment by string ID."""
    collection: Collection = db.get_collection(COLLECTION_ASSESSMENTS)
    return collection.find_one({"_id": ObjectId(assessment_id)})


def get_assessments_by_owner(owner_id: str):
    """List all assessments owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_ASSESSMENTS)
    cursor = collection.find({"owner_id": owner_id}).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def update_assessment_status(
    assessment_id: str,
    status: AssessmentStatus,
    error_message: str | None = None,
    completed_at=None,
    started_at=None,
) -> bool:
    """Update an assessment's status and timing fields."""
    collection: Collection = db.get_collection(COLLECTION_ASSESSMENTS)
    update = {"$set": {"status": status.value if hasattr(status, "value") else status}}
    if error_message is not None:
        update["$set"]["error_message"] = error_message
    if completed_at is not None:
        update["$set"]["completed_at"] = completed_at
    if started_at is not None:
        update["$set"]["started_at"] = started_at
    result = collection.update_one({"_id": ObjectId(assessment_id)}, update)
    return result.modified_count > 0


def cancel_assessment(assessment_id: str) -> bool:
    """Mark an assessment as cancelled."""
    return update_assessment_status(assessment_id, AssessmentStatus.CANCELLED)


# ---------------------------------------------------------------------------
# Finding CRUD
# ---------------------------------------------------------------------------

def create_finding(finding_data: dict) -> ObjectId:
    """Create a new finding record."""
    collection: Collection = db.get_collection(COLLECTION_FINDINGS)
    result = collection.insert_one(finding_data)
    return result.inserted_id


def get_findings_by_assessment(assessment_id: str):
    """List all findings for an assessment."""
    collection: Collection = db.get_collection(COLLECTION_FINDINGS)
    cursor = collection.find({"assessment_id": assessment_id})
    return [_to_str_id(doc) for doc in cursor]


def count_findings_by_assessment(assessment_id: str) -> int:
    """Count findings for an assessment."""
    collection: Collection = db.get_collection(COLLECTION_FINDINGS)
    return collection.count_documents({"assessment_id": assessment_id})
