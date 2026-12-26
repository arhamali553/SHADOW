"""CRUD operations for reconnaissance results and asset inventory."""

from bson import ObjectId
from pymongo.collection import Collection

from app.core.database import db
from app.models.reconnaissance import AssetType

# Phase 6 collection names.
COLLECTION_RECON_RESULTS = "recon_results"
COLLECTION_ASSETS = "assets"
COLLECTION_ASSET_RELATIONSHIPS = "asset_relationships"
COLLECTION_DNS_RECORDS = "dns_records"
COLLECTION_SSL_CERTIFICATES = "ssl_certificates"
COLLECTION_WEB_TECHNOLOGIES = "web_technologies"


def _to_str_id(doc: dict) -> dict:
    """Convert MongoDB _id to string id in a document copy."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    return doc


# ---------------------------------------------------------------------------
# Recon Result CRUD
# ---------------------------------------------------------------------------

def create_recon_result(result_data: dict) -> ObjectId:
    """Create a new reconnaissance result record."""
    collection: Collection = db.get_collection(COLLECTION_RECON_RESULTS)
    result = collection.insert_one(result_data)
    return result.inserted_id


def get_recon_result(result_id: str):
    """Find a recon result by string ID."""
    collection: Collection = db.get_collection(COLLECTION_RECON_RESULTS)
    return collection.find_one({"_id": ObjectId(result_id)})


def get_recon_results_by_owner(owner_id: str):
    """List all recon results owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_RECON_RESULTS)
    cursor = collection.find({"owner_id": owner_id}).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


# ---------------------------------------------------------------------------
# Asset CRUD
# ---------------------------------------------------------------------------

def create_asset(asset_data: dict) -> ObjectId:
    """Create a new asset record."""
    collection: Collection = db.get_collection(COLLECTION_ASSETS)
    result = collection.insert_one(asset_data)
    return result.inserted_id


def get_asset(asset_id: str):
    """Find an asset by string ID."""
    collection: Collection = db.get_collection(COLLECTION_ASSETS)
    return collection.find_one({"_id": ObjectId(asset_id)})


def get_assets_by_owner(owner_id: str):
    """List all assets owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_ASSETS)
    cursor = collection.find({"owner_id": owner_id}).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def get_assets_by_type(owner_id: str, asset_type: AssetType):
    """List assets of a specific type owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_ASSETS)
    cursor = collection.find(
        {"owner_id": owner_id, "asset_type": asset_type.value}
    ).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


# ---------------------------------------------------------------------------
# Asset Relationship CRUD
# ---------------------------------------------------------------------------

def create_asset_relationship(rel_data: dict) -> ObjectId:
    """Create a new asset relationship record."""
    collection: Collection = db.get_collection(COLLECTION_ASSET_RELATIONSHIPS)
    result = collection.insert_one(rel_data)
    return result.inserted_id


def get_asset_relationships(asset_id: str):
    """List all relationships involving an asset (as source or target)."""
    collection: Collection = db.get_collection(COLLECTION_ASSET_RELATIONSHIPS)
    cursor = collection.find({
        "$or": [
            {"source_asset_id": asset_id},
            {"target_asset_id": asset_id},
        ]
    }).sort("created_at", -1)
    return [_to_str_id(doc) for doc in cursor]


# ---------------------------------------------------------------------------
# DNS Record CRUD
# ---------------------------------------------------------------------------

def create_dns_record(record_data: dict) -> ObjectId:
    """Create a new DNS record."""
    collection: Collection = db.get_collection(COLLECTION_DNS_RECORDS)
    result = collection.insert_one(record_data)
    return result.inserted_id


def get_dns_records_by_asset(asset_id: str):
    """List all DNS records for an asset."""
    collection: Collection = db.get_collection(COLLECTION_DNS_RECORDS)
    cursor = collection.find({"asset_id": asset_id}).sort("discovered_at", -1)
    return [_to_str_id(doc) for doc in cursor]


# ---------------------------------------------------------------------------
# SSL Certificate CRUD
# ---------------------------------------------------------------------------

def create_ssl_certificate(cert_data: dict) -> ObjectId:
    """Create a new SSL certificate record."""
    collection: Collection = db.get_collection(COLLECTION_SSL_CERTIFICATES)
    result = collection.insert_one(cert_data)
    return result.inserted_id


def get_ssl_certificate_by_asset(asset_id: str):
    """Get the SSL certificate for an asset."""
    collection: Collection = db.get_collection(COLLECTION_SSL_CERTIFICATES)
    return collection.find_one({"asset_id": asset_id})


# ---------------------------------------------------------------------------
# Web Technology CRUD
# ---------------------------------------------------------------------------

def create_web_technology(tech_data: dict) -> ObjectId:
    """Create a new web technology record."""
    collection: Collection = db.get_collection(COLLECTION_WEB_TECHNOLOGIES)
    result = collection.insert_one(tech_data)
    return result.inserted_id


def get_web_technologies_by_asset(asset_id: str):
    """List all web technologies for an asset."""
    collection: Collection = db.get_collection(COLLECTION_WEB_TECHNOLOGIES)
    cursor = collection.find({"asset_id": asset_id}).sort("discovered_at", -1)
    return [_to_str_id(doc) for doc in cursor]
