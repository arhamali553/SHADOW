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
