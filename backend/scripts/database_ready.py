"""Windows database preflight. Never switch database modes on failure."""
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.config import settings
from app.core.database import db


def main():
    mode = settings.database_mode
    print("Selected MongoDB mode", mode)
    if sys.argv[1] == "start":
        if not settings.mongodb_uri:
            raise RuntimeError("Atlas configuration missing")
        return 0
    for _ in range(4):
        try:
            with urllib.request.urlopen("http://127.0.0.1:8000/health/database", timeout=15) as r:
                status = json.load(r)
            if status.get("connected") is True and status.get("mode") == mode:
                print("MongoDB health verified", mode)
                return 0
        except (OSError, ValueError):
            pass
        time.sleep(1)
    return 1


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:
        print("Database check failed", type(exc).__name__)
        code = 1
    finally:
        db.disconnect()
    if code:
        print("Check Atlas connectivity and backend availability.")
    sys.exit(code)
