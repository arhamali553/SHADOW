"""No external credentials, clients or Atlas writes in these tests."""
from types import SimpleNamespace
import pytest
from app.core.atlas_testing import (
    TEST_NAME, TEST_USER, REQUIRED, validate_environment, verify_scope, migrate_test,
)
from .test_schema_plan import Catalog, Collection


def config():
    return dict(PYTHON_DOTENV_DISABLED="1", SHADOW_ATLAS_TEST_DATABASE=TEST_NAME,
                SHADOW_ATLAS_TEST_URI=f"mongodb+srv://{TEST_USER}:dummy@example.mongodb.net/{TEST_NAME}?authSource=admin")


def test_allow_explicit_isolated_configuration():
    assert validate_environment(config()) == config()["SHADOW_ATLAS_TEST_URI"]


@pytest.mark.parametrize("key,value", [
    ("MONGODB_DB_NAME", "shadow_db"), ("MONGODB_URI", "set"),
    ("SHADOW_ATLAS_TEST_DATABASE", "shadow_db"), ("PYTHON_DOTENV_DISABLED", "0"),
    ("SHADOW_ATLAS_TEST_URI", ""),
])
def test_refuse_application_environment(key, value):
    with pytest.raises(ValueError):
        validate_environment({**config(), key:value})


@pytest.mark.parametrize("source,target", [
    (TEST_NAME, "shadow_db"), (TEST_NAME, ""), (TEST_USER, "other"),
    ("example.mongodb.net", "127.0.0.1"), ("authSource=admin", "tls=false"),
])
def test_refuse_ambiguous_test_target(source, target):
    env = config()
    env["SHADOW_ATLAS_TEST_URI"] = env["SHADOW_ATLAS_TEST_URI"].replace(source, target)
    with pytest.raises(ValueError):
        validate_environment(env)


def catalog():
    c = Catalog()
    c.name = TEST_NAME
    c.auth = {"authenticatedUsers":[{"user":TEST_USER,"db":"admin"}],
              "authenticatedUserRoles":[{"role":"readWrite","db":TEST_NAME}]}
    c.client = SimpleNamespace(admin=SimpleNamespace(command=lambda _: {"authInfo":c.auth}))
    return c


def test_reject_extra_privileges_before_writes():
    c = catalog()
    c.auth["authenticatedUserRoles"].append({"role":"readWrite","db":"shadow_db"})
    with pytest.raises(PermissionError):
        migrate_test(c)
    assert not c


def test_reject_wrong_database_before_inspection():
    c = catalog()
    c.name = "shadow_db"
    with pytest.raises(ValueError):
        verify_scope(c)


def test_simulated_migration_preserves_documents_and_custom_indexes(monkeypatch):
    c = catalog()
    c["users"] = Collection([{"name":"custom_unique","key":{"email":1},"unique":True}])
    original = {"_id": 1, "username":"synthetic"}
    monkeypatch.setattr(Collection, "find", lambda self, _: [original] if self is c["users"] else [], raising=False)
    create = Collection.create_index
    def add(self, keys, **options):
        create(self, keys, **options)
        self[-1]["name"] = str(keys)
    monkeypatch.setattr(Collection, "create_index", add)
    migrate_test(c)
    assert set(c) == REQUIRED
    assert c["users"][0]["name"] == "custom_unique"
    assert c["auth_sessions"][0]["expireAfterSeconds"] == 0
    assert c["password_reset_tokens"][-1]["expireAfterSeconds"] == 0


def test_refuse_expiring_records_before_creating_indexes(monkeypatch):
    c = catalog()
    c["auth_sessions"] = Collection()
    monkeypatch.setattr(Collection, "find_one", lambda *_: {"_id":1}, raising=False)
    with pytest.raises(RuntimeError, match="TTL"):
        migrate_test(c)
    assert not c["auth_sessions"] and len(c) == 1


def test_detect_changed_document(monkeypatch):
    c = catalog()
    c["users"] = Collection()
    row = {"_id":1, "value":"original"}
    monkeypatch.setattr(Collection, "find", lambda self, _: [row] if self is c["users"] else [], raising=False)
    create = Collection.create_index
    def tamper(self, keys, **options):
        create(self, keys, **options)
        self[-1]["name"] = str(keys)
        row["value"] = "modified"
    monkeypatch.setattr(Collection, "create_index", tamper)
    with pytest.raises(RuntimeError, match="Documents or existing indexes"):
        migrate_test(c)
