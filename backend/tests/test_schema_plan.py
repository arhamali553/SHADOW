"""Migration contract using a recording catalog. No database connections."""
import pytest
from app.core.database import COLLECTIONS
from app.core.schema import INDEXES, LEGACY, EMBEDDED, initialize_indexes


class Catalog(dict):
    def list_collection_names(self):
        return list(self)

    def __missing__(self, name):
        self[name] = Collection()
        return self[name]


class Collection(list):
    def list_indexes(self):
        return iter(self)

    def create_index(self, keys, **options):
        self.append({"key": dict(keys), **options})


def test_all_original_references_classified():
    assert len(COLLECTIONS) == 26
    assert set(COLLECTIONS) == (set(INDEXES) - {"auth_sessions"}) | LEGACY | EMBEDDED
    assert not (set(INDEXES) & (LEGACY | EMBEDDED))


def test_dry_run_and_repeat_application():
    catalog = Catalog(users=Collection([{"key": {"email": 1}, "unique": True, "name": "custom"}]))
    plan = initialize_indexes(catalog, {"auth_sessions"})
    assert list(catalog) == ["users"] and len(catalog["users"]) == 1
    assert ("users", "keep", INDEXES["users"][0]) in plan
    with pytest.raises(ValueError, match="TTL"):
        initialize_indexes(catalog, {"auth_sessions"}, apply=True)
    assert len(catalog["users"]) == 1
    initialize_indexes(catalog, INDEXES, apply=True, allow_expiry=True)
    assert set(catalog) == set(INDEXES)
    assert catalog["users"][0]["name"] == "custom"
    assert catalog["password_reset_tokens"][-1]["expireAfterSeconds"] == 0
    assert catalog["auth_sessions"][0]["expireAfterSeconds"] == 0
    repeated = initialize_indexes(catalog, INDEXES, apply=True, allow_expiry=True)
    assert all(op == "keep" for _, op, _ in repeated)
    assert all(len(catalog[k]) == len(specs) for k, specs in INDEXES.items())


def test_block_conflicting_index_without_touching_catalog():
    catalog = Catalog(users=Collection([{"key": {"username": 1}}]))
    with pytest.raises(ValueError, match="Conflicting"):
        initialize_indexes(catalog, apply=True)
    assert len(catalog["users"]) == 1
