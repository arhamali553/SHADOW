"""Dedicated tests for large multipart ZIP uploads (1 MiB - 50+ MiB),
temporary directory cleanup, technology detection, and 4-format report downloads.
"""

import glob
import io
import json
import os
import tempfile
import zipfile
from unittest.mock import patch

from bson import ObjectId
from fastapi.testclient import TestClient

from app.core.dependencies import get_current_user
from main import app

_USER_A = {
    "id": "owner-a",
    "username": "user_a",
    "email": "a@test.local",
    "role": "user",
    "is_active": True,
}


def _make_sized_zip(target_bytes: int, manifest_type: str = "react") -> bytes:
    """Create a valid ZIP archive whose compressed size is >= target_bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        if manifest_type == "react":
            zf.writestr("package.json", json.dumps({"name": "demo-react", "dependencies": {"react": "^18.2.0"}}))
            zf.writestr("src/App.jsx", "export default function App() { return <h1>Demo</h1>; }\n")
        elif manifest_type == "fastapi":
            zf.writestr("requirements.txt", "fastapi==0.115.0\nuvicorn==0.30.0\n")
            zf.writestr("main.py", "from fastapi import FastAPI\napp = FastAPI()\n")
        elif manifest_type == "node":
            zf.writestr("package.json", json.dumps({"name": "demo-node", "dependencies": {"express": "^4.19.0"}}))
            zf.writestr("index.js", "const express = require('express');\n")
        zf.writestr("README.md", "# Synthetic Project\n")
        # Pad with incompressible pseudo-random bytes so compressed size matches target_bytes
        current = buf.getvalue()
        remaining = max(0, target_bytes - len(current) - 256)
        if remaining > 0:
            chunk = os.urandom(min(remaining, 9 * 1024 * 1024))
            idx = 0
            while remaining > 0:
                piece = chunk[: min(remaining, len(chunk))]
                zf.writestr(f"assets/blob_{idx}.bin", piece)
                remaining -= len(piece)
                idx += 1
    return buf.getvalue()


class TestLargeZipUploadsAndCleanup:
    def test_large_zip_sizes_and_50mib_boundary(self):
        app.dependency_overrides[get_current_user] = lambda: _USER_A
        before_dirs = set(glob.glob(os.path.join(tempfile.gettempdir(), "shadow_review_*")))
        try:
            client = TestClient(app)
            # Test 1 MiB, 10 MiB, 25 MiB, ~43.72 MiB, 44 MiB, 49 MiB, 50 MiB (<= 50 MiB)
            for label, target in [
                ("1 MiB", 1 * 1024 * 1024),
                ("10 MiB", 10 * 1024 * 1024),
                ("25 MiB", 25 * 1024 * 1024),
                ("43.72 MiB", int(43.72 * 1024 * 1024)),
                ("44 MiB", 44 * 1024 * 1024),
                ("49 MiB", 49 * 1024 * 1024),
                ("50 MiB", 50 * 1024 * 1024 - 4096),
            ]:
                data = _make_sized_zip(target, "react")
                assert len(data) <= 50 * 1024 * 1024, f"{label} exceeded 50 MiB"
                resp = client.post(
                    "/project-review/upload",
                    files={"file": (f"project_{label.replace(' ', '_')}.zip", data, "application/zip")},
                )
                assert resp.status_code == 200, f"{label} failed: {resp.text}"
                body = resp.json()
                assert body["archive_bytes"] == len(data)
                assert body["project_type"] != "UNKNOWN"
                assert body["file_count"] >= 3

            # Over 50 MiB must be rejected with 400
            oversized = _make_sized_zip(50 * 1024 * 1024 + 512 * 1024, "react")
            assert len(oversized) > 50 * 1024 * 1024
            over_resp = client.post(
                "/project-review/upload",
                files={"file": ("oversized.zip", oversized, "application/zip")},
            )
            assert over_resp.status_code == 400
        finally:
            app.dependency_overrides.clear()

        after_dirs = set(glob.glob(os.path.join(tempfile.gettempdir(), "shadow_review_*")))
        assert after_dirs == before_dirs, f"Temp dirs leaked: {after_dirs - before_dirs}"

    def test_technology_detection_for_python_and_node(self):
        app.dependency_overrides[get_current_user] = lambda: _USER_A
        try:
            client = TestClient(app)
            for mtype in ("fastapi", "node", "react"):
                data = _make_sized_zip(1024, mtype)
                resp = client.post(
                    "/project-review/upload",
                    files={"file": (f"{mtype}.zip", data, "application/zip")},
                )
                assert resp.status_code == 200
                assert resp.json()["project_type"] != "UNKNOWN"
        finally:
            app.dependency_overrides.clear()


class TestProjectReviewReportDownloads:
    def test_generate_and_download_all_four_formats(self, tmp_path):
        review_oid = ObjectId()
        fake_review = {
            "_id": review_oid,
            "owner_id": _USER_A["id"],
            "archive_name": "sample-react.zip",
            "project_type": "react",
            "config_review": {
                "risk_level": "medium",
                "findings": [
                    {
                        "title": "Hardcoded debug flag",
                        "description": "DEBUG=true found in config",
                        "severity": "medium",
                        "file": ".env.example",
                        "remediation": "Set DEBUG=false in production.",
                    }
                ],
            },
        }
        stored_reports = {}

        def fake_create_report(doc):
            oid = ObjectId()
            doc = dict(doc)
            doc["_id"] = oid
            stored_reports[str(oid)] = doc
            return oid

        def fake_update_report(rid, updates):
            stored_reports[rid].update(updates)
            return True

        def fake_get_report(rid):
            return stored_reports.get(rid)

        app.dependency_overrides[get_current_user] = lambda: _USER_A
        with patch("app.api.routes.project_review.get_review_result", return_value=fake_review), \
             patch("app.api.routes.project_review.create_report", side_effect=fake_create_report), \
             patch("app.api.routes.project_review.update_report", side_effect=fake_update_report), \
             patch("app.crud.reporting.get_report", side_effect=fake_get_report), \
             patch("app.api.routes.project_review.settings.report_storage_path", str(tmp_path)):
            try:
                client = TestClient(app)
                for fmt, expected_mime, magic in [
                    ("pdf", "application/pdf", b"%PDF"),
                    ("html", "text/html", b"<!DOCTYPE html>"),
                    ("csv", "text/csv", b"Report ID"),
                    ("json", "application/json", b"{"),
                ]:
                    gen = client.post(
                        f"/project-review/{review_oid}/report",
                        json={"title": f"Test {fmt}", "report_format": fmt},
                    )
                    assert gen.status_code == 200, gen.text
                    gdata = gen.json()
                    assert gdata["vulnerability_count"] == 1
                    rid = gdata["report_id"]

                    dl = client.get(f"/reports/{rid}/download")
                    assert dl.status_code == 200
                    assert expected_mime in dl.headers.get("content-type", "")
                    assert len(dl.content) > 0
                    assert magic in dl.content[:200]
            finally:
                app.dependency_overrides.clear()
