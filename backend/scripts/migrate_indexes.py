"""Explicit Atlas migration. Dry run by default. Only additive operations."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.core.database import db, settings
from app.core.schema import INDEXES, initialize_indexes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm-database")
    parser.add_argument("--allow-expiry", action="store_true")
    parser.add_argument("--initialize", action="append", choices=sorted(INDEXES), default=[])
    args = parser.parse_args()
    if settings.database_mode != "atlas" or settings.mongodb_db_name != "shadow_db":
        parser.error("Production migration requires the configured Atlas shadow_db")
    if args.apply and args.confirm_database != "shadow_db":
        parser.error("Application requires explicit production confirmation")
    print("APPLY" if args.apply else "READ ONLY DRY RUN")
    db.connect()
    rows = initialize_indexes(db.database, args.initialize, apply=args.apply,
                              allow_expiry=args.allow_expiry)
    for name, action, spec in rows:
        print(action, name, spec or "absent, no collection creation")
    return int(any(op == "conflict" for _, op, _ in rows))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("Migration aborted", type(exc).__name__)
        raise SystemExit(1)
    finally:
        db.disconnect()
