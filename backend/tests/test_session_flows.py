"""Offline controls using synthetic data only."""
import pytest
from .session_store import _InMemoryDBManager
from .session_workflows import CASES


@pytest.mark.parametrize("case", (*CASES, "admin_ownership"))
def test_session_flow(case, monkeypatch, workflow):
    from app.core.database import db
    store = _InMemoryDBManager()
    monkeypatch.setattr(db, "database", store)
    workflow(store, case)
    assert not any(col.docs for col in store._cols.values())
