"""Secure local bootstrap script to create the first SHADOW administrator.

Usage (run manually from terminal — never executed automatically):
    D:\\SHADOW\\.venv\\Scripts\\python.exe D:\\SHADOW\\backend\\scripts\\create_admin.py

Uses hidden password input (getpass), Argon2 hashing, duplicate checks,
explicit confirmation, and writes an audit log entry.
"""

from datetime import datetime, timezone
import getpass
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.core.database import COLLECTION_USERS, db
from app.core.security import hash_password
from app.crud.admin import write_audit_log
from app.crud.user import create_user, get_user_by_email, get_user_by_username


def main() -> int:
    print("=== SHADOW Local Administrator Bootstrap ===")
    confirm = input("Type 'CREATE_ADMIN' to confirm creating an administrator account: ").strip()
    if confirm != "CREATE_ADMIN":
        print("Aborted.")
        return 1

    username = input("Admin username (min 3 chars): ").strip()
    if len(username) < 3:
        print("ERROR: Username must be at least 3 characters.")
        return 1

    email = input("Admin email: ").strip().lower()
    if "@" not in email or "." not in email:
        print("ERROR: Enter a valid email address.")
        return 1

    password = getpass.getpass("Admin password (hidden, min 8 chars): ")
    if len(password) < 8:
        print("ERROR: Password must be at least 8 characters.")
        return 1

    password_confirm = getpass.getpass("Confirm admin password (hidden): ")
    if password != password_confirm:
        print("ERROR: Passwords do not match.")
        return 1

    db.connect()
    try:
        users = db.get_collection(COLLECTION_USERS)
        existing_admins = users.count_documents({"role": "admin"})
        if existing_admins > 0:
            proceed = input(
                f"Notice: {existing_admins} admin account(s) already exist. Type 'YES' to continue: "
            ).strip()
            if proceed != "YES":
                print("Aborted.")
                return 1

        if get_user_by_email(email):
            print("ERROR: Email already registered.")
            return 1
        if get_user_by_username(username):
            print("ERROR: Username already taken.")
            return 1

        user_doc = {
            "username": username,
            "display_name": username,
            "email": email,
            "hashed_password": hash_password(password),
            "role": "admin",
            "is_active": True,
            "created_at": datetime.now(timezone.utc),
        }
        inserted_id = create_user(user_doc)
        write_audit_log(
            actor_id="local_bootstrap",
            actor_email=email,
            action="admin.bootstrapped",
            target_user_id=str(inserted_id),
            details={"method": "cli_create_admin"},
        )
        print(f"SUCCESS: Administrator '{username}' created (id={inserted_id}).")
        return 0
    finally:
        db.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
