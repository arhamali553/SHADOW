"""MongoDB database connection management using PyMongo.

Handles connection lifecycle, collection access, and connection
verification for MongoDB Atlas. All credentials come from environment
variables; none are hard-coded in source.
"""

import logging
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, PyMongoError, ServerSelectionTimeoutError

from app.core.config import settings

logger = logging.getLogger(__name__)

# Collection names used across the platform.
COLLECTION_USERS = "users"
COLLECTION_PROJECTS = "projects"
COLLECTION_SCANS = "scans"
COLLECTION_VULNERABILITIES = "vulnerabilities"
COLLECTION_EVIDENCE = "evidence"
COLLECTION_SCAN_HISTORY = "scan_history"

COLLECTIONS = (
    COLLECTION_USERS,
    COLLECTION_PROJECTS,
    COLLECTION_SCANS,
    COLLECTION_VULNERABILITIES,
    COLLECTION_EVIDENCE,
    COLLECTION_SCAN_HISTORY,
)


COLLECTIONS += (
    "targets", "assessments", "findings", "review_results", "reports", "report_files",
    "notifications", "notification_preferences", "password_reset_tokens",
    "ai_conversations", "ai_messages", "audit_logs", "platform_settings",
    "recon_results", "assets", "asset_relationships", "dns_records",
    "ssl_certificates", "web_technologies", "vuln_evidence",
)
PARENTS = {
    "notifications": "user_id", "notification_preferences": "user_id",
    "password_reset_tokens": "user_id", "ai_messages": "conversation_id",
    "audit_logs": "target_user_id", "report_files": "report_id",
    "findings": "assessment_id", "vuln_evidence": "vulnerability_id",
}


class Database:
    """Share a single pooled client across requests."""

    def __init__(self):
        self.client = None
        self.database = None

    def connect(self):
        if not settings.mongodb_uri:
            raise RuntimeError("MongoDB configuration missing")
        if self.client is None:
            from urllib.parse import urlsplit
            address = urlsplit(settings.mongodb_uri)
            if (address.scheme not in {"mongodb+srv", "mongodb"}
                    or not address.hostname or not address.hostname.endswith(".mongodb.net")):
                raise RuntimeError("Expected a MongoDB Atlas host")
            self.client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=12000,
                                      connectTimeoutMS=8000, maxPoolSize=50,
                                      waitQueueTimeoutMS=5000)
        self.client.admin.command("ping")
        self.database = self.client[settings.mongodb_db_name]

    def disconnect(self) -> None:
        """Close the MongoDB connection."""
        if self.client:
            self.client.close()
            self.client = None
            self.database = None
            logger.info("Disconnected from MongoDB")

    def get_collection(self, name: str):
        """Return a collection by name, raising if not connected."""
        if self.database is None:
            raise RuntimeError("Database not connected")
        return self.database[name]


db = Database()


def get_database():
    """Return the connected database instance."""
    if db.database is None:
        raise RuntimeError("Database not connected")
    return db.database


def is_connected() -> bool:
    """Return True if a client exists and a ping succeeds."""
    if db.client is None:
        return False
    try:
        if db.database is None:
            db.connect()
        db.client.admin.command("ping")
        return True
    except (ConnectionFailure, ServerSelectionTimeoutError, PyMongoError):
        return False
