"""CRUD operations for the users collection."""

from bson import ObjectId

from app.core.database import COLLECTION_USERS, db


def get_user_by_email(email: str):
    """Find a user document by email address."""
    collection = db.get_collection(COLLECTION_USERS)
    return collection.find_one({"email": email})


def get_user_by_username(username: str):
    """Find a user document by username."""
    collection = db.get_collection(COLLECTION_USERS)
    return collection.find_one({"username": username})


def get_user_by_id(user_id: str):
    """Find a user document by string ID."""
    collection = db.get_collection(COLLECTION_USERS)
    return collection.find_one({"_id": ObjectId(user_id)})


def create_user(user_data: dict) -> ObjectId:
    """Insert a new user document and return its ObjectId."""
    collection = db.get_collection(COLLECTION_USERS)
    result = collection.insert_one(user_data)
    return result.inserted_id
