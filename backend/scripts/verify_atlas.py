"""Read-only Atlas metadata verification. No document values or endpoints logged."""
from pathlib import Path
import sys
import json
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.core.database import db, settings, COLLECTIONS, PARENTS


def audit():
    print("Selected mode", settings.database_mode, flush=True)
    if settings.database_mode != "atlas" or settings.mongodb_db_name != "shadow_db":
        raise RuntimeError("Expected Atlas application configuration")
    db.connect()
    database = db.database
    print("PyMongo ping", database.command("ping")["ok"], flush=True)
    print("Expected database selected", database.name == "shadow_db")
    existing = set(database.list_collection_names())
    print("Total collections", len(existing))
    print("Collections present", len(existing.intersection(COLLECTIONS)), "of", len(COLLECTIONS))
    print("Missing", sorted(set(COLLECTIONS) - existing))
    print("Administrator exists", database.users.find_one({"role": "admin"}, {"_id": 1}) is not None)
    print("Active administrator exists", database.users.find_one({"role": "admin", "is_active": True}, {"_id": 1}) is not None)
    for name in sorted(existing):
        indexes = list(database[name].list_indexes())
        keys = [list(i["key"]) for i in indexes]
        print(name, len(indexes), "indexes", json.dumps(keys))
        if name == "users":
            for field in ("username", "email"):
                print(field, "unique", any(list(i["key"]) == [field] and i.get("unique") for i in indexes))
        if name in ("password_reset_tokens", "auth_sessions"):
            print("TTL on expires_at", any(list(i["key"]) == ["expires_at"] and i.get("expireAfterSeconds") == 0 for i in indexes))
        if name in PARENTS or name in ("reports", "review_results", "assessments", "targets", "vulnerabilities"):
            print("  scope prefix", any(k[0] == PARENTS.get(name,"owner_id") for k in keys),
                  "timestamp", any("created_at" in k or "updated_at" in k for k in keys))


if __name__ == "__main__":
    try:
        audit()
    except Exception as exc:
        print("Atlas verification failed", type(exc).__name__, getattr(exc, "code", None))
        raise SystemExit(1)
    finally:
        db.disconnect()
