"""Regression tests for the Project ZIP Upload & Review System.

Covers multipart/form-data upload, archive validation, binary integrity,
project detection, structure/dependency/config/quality review, auth,
ownership enforcement, report generation/download, redaction, and temp
cleanup.

Unit tests import app modules directly (no database, no TestClient).
Endpoint-level tests use TestClient with app.dependency_overrides to bypass
get_current_user (MongoDB is not connected in this environment).

Integration tests that require MongoDB follow the skip-if-not-connected
pattern from test_auth.py / test_phase11.py.
"""

import io
import os
import sys
import zipfile

import pytest

# Set a test JWT secret before importing app modules so token encode/decode works.
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-testing-only-change-in-production")

# Ensure backend directory is on the import path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.services.project_review.archive import (
    validate_and_extract,
    cleanup_temp_dir,
    ArchiveError,
    validate_zip_signature,
    ArchiveInfo,
)
from app.services.project_review.engine import review_engine, ProjectReviewEngine
from app.services.project_review.detector import (
    detect_project_type,
    describe_type,
    DetectionResult,
)
from app.services.project_review.structure import explore_structure, tree_to_dict
from app.services.project_review.dependencies import build_inventory, inventory_to_dict
from app.services.project_review.config_review import review_configs, config_review_to_dict
from app.services.project_review.quality import review_quality, quality_to_dict

from app.core.security import create_access_token, decode_token

# ---------------------------------------------------------------------------
# Fixture paths
# ---------------------------------------------------------------------------

# test file: <root>/backend/tests/test_project_review.py
# fixtures live at: <root>/verification/project_review_final/fixtures/
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT_DIR = os.path.dirname(BACKEND_DIR)
FIXTURE_DIR = os.path.join(ROOT_DIR, "verification", "project_review_final", "fixtures")


def fixture(name: str) -> str:
    return os.path.join(FIXTURE_DIR, name)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_token(user_id: str = "test-user-1") -> str:
    return create_access_token(data={"sub": "test@example.com", "user_id": user_id})


def _override_auth(app):
    """Bypass get_current_user for TestClient endpoint tests."""
    from app.core.dependencies import get_current_user
    app.dependency_overrides[get_current_user] = lambda: {"id": "test-user-1"}


def _read_zip_bytes(name: str) -> bytes:
    with open(fixture(name), "rb") as f:
        return f.read()


# ===========================================================================
# UNIT TESTS: archive validation
# ===========================================================================

class TestZipSignature:
    def test_valid_zip_signature_passes(self):
        data = _read_zip_bytes("valid_small.zip")
        # Should not raise
        validate_zip_signature(data)

    def test_invalid_zip_rejected(self):
        data = _read_zip_bytes("invalid_zip.zip")
        with pytest.raises(ArchiveError, match="Invalid ZIP signature"):
            validate_zip_signature(data)

    def test_empty_bytes_rejected(self):
        with pytest.raises(ArchiveError, match="Invalid ZIP signature"):
            validate_zip_signature(b"")


class TestArchiveValidation:
    def test_valid_small_extracts(self):
        data = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(data, "valid_small.zip")
        assert isinstance(info, ArchiveInfo)
        assert info.file_count >= 1
        assert info.temp_dir and os.path.isdir(info.temp_dir)
        cleanup_temp_dir(info.temp_dir)

    def test_oversized_rejected(self):
        data = _read_zip_bytes("oversized.zip")
        with pytest.raises(ArchiveError, match="Archive too large"):
            validate_and_extract(data, "oversized.zip")

    def test_corrupted_rejected(self):
        data = _read_zip_bytes("corrupted.zip")
        with pytest.raises(ArchiveError, match="Corrupted or invalid ZIP"):
            validate_and_extract(data, "corrupted.zip")

    def test_empty_zip_allowed(self):
        data = _read_zip_bytes("empty.zip")
        info = validate_and_extract(data, "empty.zip")
        assert info.file_count == 0
        cleanup_temp_dir(info.temp_dir)

    def test_encrypted_rejected(self):
        data = _read_zip_bytes("encrypted.zip")
        with pytest.raises(ArchiveError, match="Encrypted"):
            validate_and_extract(data, "encrypted.zip")

    def test_traversal_rejected(self):
        data = _read_zip_bytes("traversal.zip")
        with pytest.raises(ArchiveError, match="traversal|Absolute path"):
            validate_and_extract(data, "traversal.zip")

    def test_nested_archive_rejected(self):
        data = _read_zip_bytes("nested_archive.zip")
        with pytest.raises(ArchiveError, match="Nested archives"):
            validate_and_extract(data, "nested_archive.zip")

    def test_symlink_rejected(self):
        data = _read_zip_bytes("symlink.zip")
        with pytest.raises(ArchiveError, match="Symbolic link"):
            validate_and_extract(data, "symlink.zip")

    def test_long_filename_allowed(self):
        # Long paths are supported when each component fits (MAX_PATH on Windows
        # bypassed via the \\?\ prefix during extraction).
        data = _read_zip_bytes("long_filename.zip")
        info = validate_and_extract(data, "long_filename.zip")
        assert info.file_count == 1
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                name = z.namelist()[0]
                assert len(name) > 260
                assert all(len(p) < 256 for p in name.split("/"))
                expected = z.read(name)
                # Use the same native path consumers receive from extraction.
                member = os.path.join(info.temp_dir, *name.split("/"))
                with open(member, "rb") as f:
                    assert f.read() == expected
        finally:
            cleanup_temp_dir(info.temp_dir)
        assert not os.path.exists(info.temp_dir)

    @pytest.mark.parametrize("name", ["a"*256, "\u00e9"*128, "aux.txt", "bad.", "bad?", "a/"*1750+"x"])
    def test_unsupported_component(self, name):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(name, b"x")
        with pytest.raises(ArchiveError, match="255|portable|3500"):
            validate_and_extract(buf.getvalue(), "test.zip")

    def test_component_boundary(self):
        name = "\u00e9"*127+"x"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(name, b"x")
        info = validate_and_extract(buf.getvalue(), "test.zip")
        try:
            assert os.path.isfile(os.path.join(info.temp_dir, name))
        finally:
            cleanup_temp_dir(info.temp_dir)

    def test_cleanup_removes_temp_dir(self):
        data = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(data, "valid_small.zip")
        temp_dir = info.temp_dir
        assert os.path.isdir(temp_dir)
        cleanup_temp_dir(temp_dir)
        assert not os.path.isdir(temp_dir)


class TestBinaryIntegrity:
    """Verify uploaded ZIP bytes round-trip intact through validation."""

    def test_valid_small_roundtrip(self):
        original = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(original, "valid_small.zip")
        # Re-zip the extracted contents and compare member names
        extracted_names = sorted(e["name"] for e in info.entries)
        with zipfile.ZipFile(io.BytesIO(original)) as zf:
            archive_names = sorted(i.filename for i in zf.infolist() if not i.is_dir())
        # names should match (normalized)
        assert extracted_names == archive_names
        cleanup_temp_dir(info.temp_dir)

    def test_react_project_integrity(self):
        original = _read_zip_bytes("react_project.zip")
        info = validate_and_extract(original, "react_project.zip")
        names = sorted(e["name"] for e in info.entries)
        assert "package.json" in names
        assert "src/App.jsx" in names
        cleanup_temp_dir(info.temp_dir)

    def test_python_project_integrity(self):
        original = _read_zip_bytes("python_project.zip")
        info = validate_and_extract(original, "python_project.zip")
        names = sorted(e["name"] for e in info.entries)
        assert "requirements.txt" in names
        assert "app/main.py" in names
        cleanup_temp_dir(info.temp_dir)


# ===========================================================================
# UNIT TESTS: detection, structure, dependencies, config, quality
# ===========================================================================

class TestDetection:
    def test_react_project_detected(self):
        data = _read_zip_bytes("react_project.zip")
        info = validate_and_extract(data, "react_project.zip")
        names = [e["name"] for e in info.entries]
        manifest_contents = {}
        import os as _os
        for dirpath, dirnames, filenames in _os.walk(info.temp_dir):
            dirnames[:] = [d for d in dirnames if d not in {
                "node_modules", ".venv", "venv", ".git", "__pycache__",
                ".pytest_cache", "build", "dist", "coverage", ".next", "out",
                ".nuxt", "target", "bin", "obj", "vendor",
            }]
            for fname in filenames:
                fpath = _os.path.join(dirpath, fname)
                base = fname.lower()
                if base in {"package.json", "requirements.txt", "pyproject.toml"}:
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                            rel = _os.path.relpath(fpath, info.temp_dir)
                            manifest_contents[rel] = fh.read()
                    except OSError:
                        pass
        ptype = detect_project_type(names, manifest_contents)
        assert ptype == "react", f"expected react, got {ptype}"
        desc = describe_type(ptype)
        assert "React" in desc
        cleanup_temp_dir(info.temp_dir)

    def test_python_project_detected(self):
        data = _read_zip_bytes("python_project.zip")
        info = validate_and_extract(data, "python_project.zip")
        names = [e["name"] for e in info.entries]
        manifest_contents = {}
        import os as _os
        for dirpath, dirnames, filenames in _os.walk(info.temp_dir):
            dirnames[:] = [d for d in dirnames if d not in {
                "node_modules", ".venv", "venv", ".git", "__pycache__",
                ".pytest_cache", "build", "dist", "coverage", ".next", "out",
                ".nuxt", "target", "bin", "obj", "vendor",
            }]
            for fname in filenames:
                fpath = _os.path.join(dirpath, fname)
                base = fname.lower()
                if base in {"package.json", "requirements.txt", "pyproject.toml"}:
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                            rel = _os.path.relpath(fpath, info.temp_dir)
                            manifest_contents[rel] = fh.read()
                    except OSError:
                        pass
        ptype = detect_project_type(names, manifest_contents)
        assert ptype in ("python", "fastapi", "flask"), f"unexpected {ptype}"
        cleanup_temp_dir(info.temp_dir)

    def test_empty_zip_unknown(self):
        data = _read_zip_bytes("empty.zip")
        info = validate_and_extract(data, "empty.zip")
        ptype = detect_project_type([], {})
        assert ptype == "unknown"
        cleanup_temp_dir(info.temp_dir)


class TestStructure:
    def test_structure_explored(self):
        data = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(data, "valid_small.zip")
        result = explore_structure(info.temp_dir, info.name)
        assert result.file_count >= 1
        assert result.root_name == info.name
        d = tree_to_dict(result.tree)
        assert d["name"] == info.name
        cleanup_temp_dir(info.temp_dir)


class TestDependencies:
    def test_dependency_inventory_react(self):
        data = _read_zip_bytes("react_project.zip")
        info = validate_and_extract(data, "react_project.zip")
        inv = build_inventory(info.temp_dir, "react")
        assert inv.project_type == "react"
        assert any(d.name == "react" for d in inv.dependencies)
        d = inventory_to_dict(inv)
        assert d["total_count"] >= 1
        cleanup_temp_dir(info.temp_dir)

    def test_dependency_inventory_python(self):
        data = _read_zip_bytes("python_project.zip")
        info = validate_and_extract(data, "python_project.zip")
        inv = build_inventory(info.temp_dir, "python")
        assert inv.project_type == "python"
        assert any(d.name == "fastapi" for d in inv.dependencies)
        cleanup_temp_dir(info.temp_dir)


class TestConfigReview:
    def test_config_review_runs(self):
        data = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(data, "valid_small.zip")
        result = review_configs(info.temp_dir)
        assert result.risk_level in ("none", "low", "medium", "high", "critical")
        assert isinstance(result.findings, list)
        d = config_review_to_dict(result)
        assert "files_scanned" in d
        cleanup_temp_dir(info.temp_dir)


class TestQuality:
    def test_quality_runs(self):
        data = _read_zip_bytes("valid_small.zip")
        info = validate_and_extract(data, "valid_small.zip")
        result = review_quality(info.temp_dir)
        assert 0 <= result.score <= 100
        assert isinstance(result.file_count, int)
        d = quality_to_dict(result)
        assert d["score"] == result.score
        cleanup_temp_dir(info.temp_dir)


# ===========================================================================
# UNIT TESTS: full engine review
# ===========================================================================

class TestEngineReview:
    def test_full_review_react(self):
        data = _read_zip_bytes("react_project.zip")
        info = validate_and_extract(data, "react_project.zip")
        result = review_engine.review(info)
        rd = result.to_dict()
        assert rd["project_detection"]["project_type"] == "react"
        assert rd["archive"]["file_count"] >= 1
        assert "structure" in rd
        assert "dependencies" in rd
        assert "config_review" in rd
        assert "quality" in rd
        cleanup_temp_dir(info.temp_dir)

    def test_full_review_python(self):
        data = _read_zip_bytes("python_project.zip")
        info = validate_and_extract(data, "python_project.zip")
        result = review_engine.review(info)
        rd = result.to_dict()
        assert rd["project_detection"]["project_type"] in ("python", "fastapi", "flask")
        assert rd["quality"]["score"] >= 0
        cleanup_temp_dir(info.temp_dir)


# ===========================================================================
# JWT / auth unit tests
# ===========================================================================

class TestAuthTokens:
    def test_create_and_decode_token(self):
        token = _make_token("user-42")
        payload = decode_token(token)
        assert payload is not None
        assert payload.get("user_id") == "user-42"

    def test_invalid_token(self):
        assert decode_token("invalid.token.string") is None
        assert decode_token("") is None


# ===========================================================================
# ENDPOINT-LEVEL TESTS via TestClient (auth overridden)
# ===========================================================================

class TestUploadEndpoint:
    """Endpoint tests hitting the FastAPI app directly with TestClient."""

    def _post_upload(self, client, zip_name, token=None):
        data = _read_zip_bytes(zip_name)
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return client.post(
            "/project-review/upload",
            files={"file": (zip_name, io.BytesIO(data), "application/zip")},
            headers=headers,
        )

    def test_upload_valid_small_react(self):
        from unittest.mock import patch
        from bson import ObjectId
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        try:
            client = TestClient(app)
            token = _make_token("u1")
            with patch("app.api.routes.project_review.create_review_result_from_engine", return_value=ObjectId()):
                response = self._post_upload(client, "react_project.zip", token=token)
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["project_type"] == "react"
            assert body["review_id"] is not None
            assert body["file_count"] >= 1
            assert body["config_risk_level"] in ("none", "low", "medium", "high", "critical")
            assert body["config_findings_count"] >= 0
        finally:
            app.dependency_overrides.clear()

    def test_upload_valid_small_python(self):
        from unittest.mock import patch
        from bson import ObjectId
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        try:
            client = TestClient(app)
            token = _make_token("u2")
            with patch("app.api.routes.project_review.create_review_result_from_engine", return_value=ObjectId()):
                response = self._post_upload(client, "python_project.zip", token=token)
            assert response.status_code == 200, response.text
            body = response.json()
            assert body["project_type"] in ("python", "fastapi", "flask")
            assert body["review_id"] is not None
        finally:
            app.dependency_overrides.clear()

    def test_upload_invalid_zip_rejected(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        try:
            client = TestClient(app)
            token = _make_token("u3")
            response = self._post_upload(client, "invalid_zip.zip", token=token)
            assert response.status_code == 400, response.text
            assert "Invalid ZIP signature" in str(response.json())
        finally:
            app.dependency_overrides.clear()

    def test_upload_oversized_rejected(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        try:
            client = TestClient(app)
            token = _make_token("u4")
            response = self._post_upload(client, "oversized.zip", token=token)
            assert response.status_code == 400, response.text
            assert "Archive too large" in str(response.json())
        finally:
            app.dependency_overrides.clear()

    def test_upload_corrupted_rejected(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        client = TestClient(app)
        token = _make_token("u5")
        response = self._post_upload(client, "corrupted.zip", token=token)
        assert response.status_code == 400, response.text

    def test_upload_empty_zip_allowed(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        client = TestClient(app)
        token = _make_token("u6")
        response = self._post_upload(client, "empty.zip", token=token)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["file_count"] == 0

    def test_upload_encrypted_rejected(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        client = TestClient(app)
        token = _make_token("u7")
        response = self._post_upload(client, "encrypted.zip", token=token)
        assert response.status_code == 400, response.text

    def test_upload_traversal_rejected(self):
        from fastapi.testclient import TestClient
        from main import app
        _override_auth(app)
        client = TestClient(app)
        token = _make_token("u8")
        response = self._post_upload(client, "traversal.zip", token=token)
        assert response.status_code == 400, response.text

    def test_upload_unauthenticated_denied(self):
        from fastapi.testclient import TestClient
        from main import app
        app.dependency_overrides.clear()
        client = TestClient(app)  # no auth override
        response = self._post_upload(client, "valid_small.zip", token=None)
        # No credentials provided → FastAPI HTTPBearer rejects before the route runs
        assert response.status_code in (401, 403), response.text

    def test_upload_limit_boundary(self):
        """An archive just under the 50 MB limit must be accepted."""
        from fastapi.testclient import TestClient
        from main import app
        from app.core.database import is_connected
        _override_auth(app)
        client = TestClient(app)
        token = _make_token("u9")
        response = self._post_upload(client, "valid_limit.zip", token=token)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["project_type"] in ("unknown", "python", "node")
        assert body["file_count"] >= 1
        # review_id is None when MongoDB is not connected (best-effort DB write)
        if is_connected():
            assert body["review_id"] is not None


# ===========================================================================
# INTEGRATION TESTS (skip if MongoDB not connected)
# ===========================================================================

class TestIntegrationPending:
    """Database-backed integration tests — skipped when MongoDB is not connected."""

    def test_mongodb_connection_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "rotation")
        assert atlas_test_database.name == "shadow_db_test"

    def test_ownership_isolation_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "ownership")
        check_roundtrip(atlas_test_database, "review_results")

    def test_report_generation_pending(self, atlas_test_database, tmp_path, monkeypatch, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "recovery")
        import asyncio
        from bson import ObjectId
        from app.api.routes.project_review import generate_review_report, GenerateReportPayload
        from app.core.config import settings
        monkeypatch.setattr(settings, "report_storage_path", str(tmp_path))
        owner = str(ObjectId())
        review = atlas_test_database.review_results.insert_one({"owner_id": owner, "archive_name": "sample.zip"})
        rid = str(review.inserted_id)
        try:
            result = asyncio.run(generate_review_report(rid, GenerateReportPayload(title="Local test"), {"id": owner}))
            stored = atlas_test_database.reports.find_one({"_id": ObjectId(result["report_id"]), "owner_id": owner})
            assert stored["review_id"] == rid
            assert (tmp_path / ("report_" + result["report_id"] + ".pdf")).read_bytes().startswith(b"%PDF")
        finally:
            atlas_test_database.reports.delete_many({"review_id": rid, "owner_id": owner})
            atlas_test_database.review_results.delete_one({"_id": review.inserted_id})
        from app.core.schema import history
        assert any(history.matches(i) for i in atlas_test_database.reports.list_indexes())

    def test_temp_cleanup_pending(self, atlas_test_database, check_roundtrip, workflow):
        assert atlas_test_database.command("ping")["ok"] == 1
        workflow(atlas_test_database, "reviews")
        info = validate_and_extract(_read_zip_bytes("valid_small.zip"), "valid_small.zip")
        cleanup_temp_dir(info.temp_dir)
        assert not os.path.exists(info.temp_dir)

