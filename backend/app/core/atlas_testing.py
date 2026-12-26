"""Fail-closed Atlas test access. No application URI is accepted here."""
import os
from contextlib import contextmanager
from hashlib import sha256
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, unquote, parse_qsl

from bson import BSON
from pymongo import MongoClient

from app.core.schema import initialize_indexes

TEST_NAME = "shadow_db_test"
TEST_USER = "shadow_integration"
REQUIRED = {
    "users", "reports", "review_results", "auth_sessions", "notifications",
    "audit_logs", "password_reset_tokens", "assessments", "assets",
    "vulnerabilities", "recon_results",
}


def validate_environment(env):
    if (env.get("PYTHON_DOTENV_DISABLED") != "1" or env.get("MONGODB_URI")
            or env.get("SHADOW_ATLAS_TEST_DATABASE") != TEST_NAME
            or env.get("MONGODB_DB_NAME", TEST_NAME) != TEST_NAME):
        raise ValueError("Dedicated test environment required")
    uri = env.get("SHADOW_ATLAS_TEST_URI", "")
    try:
        address = urlsplit(uri)
        options = parse_qsl(address.query, strict_parsing=True)
        valid = (address.scheme == "mongodb+srv" and address.hostname
                 and address.hostname.endswith(".mongodb.net") and not address.port
                 and address.path == "/" + TEST_NAME and not address.fragment
                 and unquote(address.username or "") == TEST_USER and address.password
                 and all(k.lower() in {"retrywrites", "w", "appname", "authsource"}
                         and (k.lower() != "authsource" or v == "admin") for k, v in options))
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Dedicated Atlas test credentials and explicit database path required")
    return uri


def verify_scope(database):
    if database.name != TEST_NAME:
        raise ValueError("Refusing a non-test database")
    auth = database.client.admin.command("connectionStatus")["authInfo"]
    if (auth.get("authenticatedUsers") != [{"user": TEST_USER, "db": "admin"}]
            or auth.get("authenticatedUserRoles") != [{"role": "readWrite", "db": TEST_NAME}]):
        raise PermissionError("Expected only readWrite on the isolated test database")


@contextmanager
def isolated_connection():
    uri = validate_environment(os.environ)
    with MongoClient(uri, tls=True, serverSelectionTimeoutMS=12000, connectTimeoutMS=8000) as client:
        database = client.get_default_database()
        verify_scope(database)
        yield database


def snapshot(database):
    # Dedicated, small, idle test database only. Never print document contents.
    indexes, documents = {}, {}
    for name in database.list_collection_names():
        col = database[name]
        for item in col.list_indexes():
            indexes[name, item["name"]] = dict(item)
        for row in col.find({}):
            key = name, BSON.encode({"_id": row["_id"]})
            documents[key] = sha256(BSON.encode(row)).digest()
    return indexes, documents


def require_ready(database):
    pending = [name for name, op, _ in initialize_indexes(database, REQUIRED)
               if op in ("create", "conflict")]
    if pending:
        raise RuntimeError("Index migration required in the test database")


def migrate_test(database):
    verify_scope(database)
    # Avoid starting a TTL monitor on stale records. Use an idle test database.
    existing = set(database.list_collection_names())
    cutoff = datetime.now(timezone.utc) + timedelta(hours=1)
    for name in ("password_reset_tokens", "auth_sessions"):
        if name in existing and database[name].find_one({"expires_at": {"$lte": cutoff}}, {"_id": 1}):
            raise RuntimeError("Test TTL data already expired or nearing expiry")
    before, original = snapshot(database)
    options = dict(apply=True, allow_expiry=True)
    rows = initialize_indexes(database, REQUIRED, **options)
    require_ready(database)
    after, current = snapshot(database)
    if original != current or any(after.get(k) != v for k, v in before.items()):
        raise RuntimeError("Documents or existing indexes changed during migration")
    repeated = initialize_indexes(database, REQUIRED, **options)
    if any(op not in ("keep", "defer") for _, op, _ in repeated):
        raise RuntimeError("Second migration was not a no-op")
    if snapshot(database) != (after, original):
        raise RuntimeError("State changed after repeat migration")
    print("Preserved documents", len(original), "preserved indexes", len(before))
    print("Created indexes", sum(op == "create" for _, op, _ in rows))
    print("Verified required indexes, both expiry indexes and repeated migration")
