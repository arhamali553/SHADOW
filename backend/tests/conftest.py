"""Offline tests only. Never connect a pytest fixture to Atlas."""
import pytest
from bson import ObjectId


@pytest.fixture
def atlas_test_database():
    pytest.skip("Atlas integration disabled by project policy. No production test writes.")


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    from .session_workflows import exercise
    return lambda database, case: exercise(database, case, tmp_path, monkeypatch)


@pytest.fixture
def check_roundtrip():
    def verify(database, name):
        key = ObjectId()
        owner = str(ObjectId())
        collection = database[name]
        row = {"_id": key, "owner_id": owner}
        if name == "users":
            row.update(username=owner, email=owner + "@example.invalid")
        collection.insert_one(row)
        try:
            assert collection.find_one({"_id": key, "owner_id": owner}) == row
            assert collection.find_one({"_id": key, "owner_id": str(ObjectId())}) is None
        finally:
            assert collection.delete_one({"_id": key, "owner_id": owner}).deleted_count == 1
    return verify


@pytest.fixture
def live_ai_provider():
    """Explicit opt-in only. Never include project or user data."""
    import os
    from urllib.parse import urlsplit
    if os.environ.get("SHADOW_RUN_LIVE_AI") != "1":
        pytest.skip("Live AI disabled. Set SHADOW_RUN_LIVE_AI=1 to test the provider.")
    from app.core.config import settings
    from app.services.ai.provider import create_provider
    endpoint = urlsplit(settings.ai_api_url)
    if not settings.ai_api_key or endpoint.scheme != "https" or not endpoint.hostname:
        pytest.fail("Live AI requires AI_API_KEY and an HTTPS AI_API_URL")
    return create_provider()
