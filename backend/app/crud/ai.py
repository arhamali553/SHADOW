"""CRUD operations for AI assistant conversations and messages."""

from bson import ObjectId
from datetime import datetime, timezone
from pymongo.collection import Collection

from app.core.database import db

# Phase 9 collection names.
COLLECTION_AI_CONVERSATIONS = "ai_conversations"
COLLECTION_AI_MESSAGES = "ai_messages"


def _to_str_id(doc: dict) -> dict:
    """Convert MongoDB _id to string id in a document copy."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    return doc


# ---------------------------------------------------------------------------
# Conversation CRUD
# ---------------------------------------------------------------------------

def create_conversation(conversation_data: dict) -> ObjectId:
    """Create a new AI conversation."""
    collection: Collection = db.get_collection(COLLECTION_AI_CONVERSATIONS)
    result = collection.insert_one(conversation_data)
    return result.inserted_id


def get_conversation(conversation_id: str):
    """Find a conversation by string ID."""
    collection: Collection = db.get_collection(COLLECTION_AI_CONVERSATIONS)
    return collection.find_one({"_id": ObjectId(conversation_id)})


def get_conversations_by_owner(owner_id: str):
    """List all conversations owned by a user."""
    collection: Collection = db.get_collection(COLLECTION_AI_CONVERSATIONS)
    cursor = collection.find({"owner_id": owner_id}).sort("updated_at", -1)
    return [_to_str_id(doc) for doc in cursor]


def update_conversation(conversation_id: str, update_data: dict) -> bool:
    """Update a conversation's metadata."""
    collection: Collection = db.get_collection(COLLECTION_AI_CONVERSATIONS)
    update = {"$set": {**update_data, "updated_at": datetime.now(timezone.utc)}}
    result = collection.update_one({"_id": ObjectId(conversation_id)}, update)
    return result.modified_count > 0


def delete_conversation(conversation_id: str) -> bool:
    """Delete a conversation and its messages."""
    collection: Collection = db.get_collection(COLLECTION_AI_CONVERSATIONS)
    result = collection.delete_one({"_id": ObjectId(conversation_id)})
    return result.deleted_count > 0


# ---------------------------------------------------------------------------
# Message CRUD
# ---------------------------------------------------------------------------

def create_message(message_data: dict) -> ObjectId:
    """Create a new AI message."""
    collection: Collection = db.get_collection(COLLECTION_AI_MESSAGES)
    result = collection.insert_one(message_data)
    return result.inserted_id


def get_message(message_id: str):
    """Find a message by string ID."""
    collection: Collection = db.get_collection(COLLECTION_AI_MESSAGES)
    return collection.find_one({"_id": ObjectId(message_id)})


def get_messages_by_conversation(conversation_id: str):
    """List all messages for a conversation."""
    collection: Collection = db.get_collection(COLLECTION_AI_MESSAGES)
    cursor = collection.find({"conversation_id": conversation_id}).sort("created_at", 1)
    return [_to_str_id(doc) for doc in cursor]


def count_messages_by_conversation(conversation_id: str) -> int:
    """Count messages in a conversation."""
    collection: Collection = db.get_collection(COLLECTION_AI_MESSAGES)
    return collection.count_documents({"conversation_id": conversation_id})
