"""Shared workflows for synthetic offline checks and separately authorized Atlas tests."""
from datetime import datetime, timedelta, timezone
import io
import secrets
from urllib.parse import urlsplit, parse_qs
import zipfile

from bson import ObjectId
from fastapi.testclient import TestClient

CASES = ("registration", "login", "rotation", "reviews", "reports", "notifications",
         "ownership", "admin", "recovery", "audit")


def exercise(database, case, tmp_path, monkeypatch, *, restart=None):
    from app.core.config import settings
    from app.core.database import db
    from app.core.security import verify_password
    from app.core.sessions import COOKIE, digest
    from app.services import password_reset_service as reset
    from app.services.notification_service import notification_service
    from main import app

    assert db.database is database
    assert not app.dependency_overrides
    monkeypatch.setattr(settings, "report_storage_path", str(tmp_path))
    monkeypatch.setattr(settings, "app_env", "production")
    origin = "https://testserver"
    monkeypatch.setattr(settings, "allowed_origins", [origin])
    headers = {"origin": origin, "x-shadow-csrf": "1"}
    sent = []
    monkeypatch.setattr(reset, "send_password_reset_email",
                        lambda _, link, minutes: (sent.append(link) or True, "test"))
    monkeypatch.setattr(reset, "send_password_changed_email", lambda *_: (True, "test"))
    ids = []

    def account(admin=False):
        client = TestClient(app, base_url=origin, headers=headers)
        name = "trial" + secrets.token_hex(10)
        credentials = {"email": name + "@example.invalid", "password": secrets.token_urlsafe(24)}
        registered = client.post("/auth/register", json=dict(credentials, username=name))
        assert registered.status_code == 201
        uid = registered.json()["id"]
        ids.append(uid)
        row = database["users"].find_one({"_id": ObjectId(uid)})
        assert row["email"] == credentials["email"] and row["role"] == "user"
        assert "hashed_password" not in registered.json()
        assert verify_password(credentials["password"], row["hashed_password"])
        if admin:
            database["users"].update_one({"_id": ObjectId(uid)}, {"$set": {"role": "admin"}})
        result = client.post("/auth/login", json=credentials)
        assert result.status_code == 200
        cookie = result.headers["set-cookie"].lower()
        assert all(k in cookie for k in ("httponly", "secure", "samesite=strict", "path=/auth"))
        client.headers["authorization"] = "Bearer " + result.json()["access_token"]
        assert client.get("/auth/me").json()["id"] == uid
        return client, uid, credentials

    try:
        client, uid, login = account()
        if case == "registration":
            assert client.post("/auth/register", json=dict(login, username="duplicate")).status_code == 400
        elif case == "login":
            assert client.post("/auth/login", json=dict(login, password="wrong-password")).status_code == 401
            assert client.post("/auth/logout").status_code == 204
            assert client.get("/auth/me").status_code == 401
            assert client.post("/auth/refresh").status_code == 204
        elif case == "rotation":
            old = client.cookies[COOKIE]
            record = database["auth_sessions"].find_one({"user_id": uid})
            assert record["digest"] == digest(old.split(".")[1]) and old not in str(record)
            assert client.post("/auth/refresh", headers={"origin":"https://foreign.invalid"}).status_code == 403
            assert client.post("/auth/logout", headers={"x-shadow-csrf":""}).status_code == 403
            # Restore the session in a fresh HTTP client with no bearer token.
            client = TestClient(app, base_url=origin, headers=headers)
            client.cookies.set(COOKIE, old, domain="testserver.local", path="/auth")
            result = client.post("/auth/refresh")
            assert result.status_code == 200 and old != client.cookies[COOKIE]
            client.headers["authorization"] = "Bearer " + result.json()["access_token"]
            assert client.get("/auth/me").json()["id"] == uid
            assert client.post("/auth/refresh", headers={"cookie": COOKIE+"="+old}).status_code == 401
            assert client.get("/auth/me").status_code == 401
            # Application logic must reject expired sessions before TTL cleanup.
            fresh, second_uid, _ = account()
            from app.core import sessions
            future = datetime.now(timezone.utc) + timedelta(days=8)
            monkeypatch.setattr(sessions, "now", lambda: future)
            assert database["auth_sessions"].find_one({"user_id":second_uid})
            assert fresh.get("/auth/me").status_code == 401
            assert fresh.post("/auth/refresh").status_code == 401
        elif case in ("reviews", "reports", "ownership", "admin_ownership"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("README.md", "Synthetic review")
            res = client.post("/project-review/upload", files={"file": ("trial.zip", buf.getvalue(), "application/zip")})
            assert res.status_code == 200
            rid = res.json()["review_id"]
            assert rid and database["review_results"].find_one({"_id":ObjectId(rid), "owner_id":uid})
            assert client.get("/project-review/").json()[0]["id"] == rid
            path = "/project-review/" + rid
            assert client.get(path).status_code == 200
            if case != "reviews":
                res = client.post(path+"/report", json={"title":"Trial","report_format":"json"})
                assert res.status_code == 200
                report = res.json()["report_id"]
                if restart is not None:
                    database = restart()
                    assert db.database is database
                    assert client.get("/auth/me").json()["id"] == uid
                assert client.get("/reports").json()[0]["id"] == report
                assert client.get("/reports/"+report+"/download").json()["target"] == "trial.zip"
                if case in ("ownership", "admin_ownership"):
                    other, _, _ = account(admin=case == "admin_ownership")
                    if case == "admin_ownership":
                        assert other.get("/admin/dashboard").status_code == 200
                        assert other.get("/reports").json() == []
                    assert other.get(path).status_code == 404
                    assert other.get("/reports/"+report).status_code == 404
                    assert other.get("/reports/"+report+"/download").status_code == 404
        elif case == "notifications":
            note = notification_service.notify_user(uid, "Trial", "Synthetic notification")
            assert any(x["id"] == note["id"] for x in client.get("/notifications").json()["items"])
            assert client.patch("/notifications/"+note["id"]+"/read").status_code == 200
            assert database["notifications"].find_one({"user_id":uid, "is_read":True})
        elif case == "admin":
            assert client.get("/admin/dashboard").status_code == 403
            admin, aid, _ = account(admin=True)
            assert admin.get("/admin/dashboard").status_code == 200
            path = "/admin/users/"+uid+"/status"
            assert admin.patch(path, json={"is_active":False}).status_code == 200
            assert client.get("/auth/me").status_code == 403
            assert admin.patch(path, json={"is_active":True}).status_code == 200
            assert client.get("/auth/me").status_code == 401
            assert client.post("/auth/refresh").status_code == 401
            assert database["audit_logs"].find_one({"actor_id":aid,"target_user_id":uid,"action":"user.status_changed"})
        elif case == "recovery":
            assert client.post("/auth/forgot-password", json={"email":login["email"]}).status_code == 200
            token = parse_qs(urlsplit(sent[0]).query)["token"][0]
            row = database["password_reset_tokens"].find_one({"user_id":uid})
            assert row["token_hash"] == reset.hash_reset_token(token) and token not in str(row)
            password = secrets.token_urlsafe(20)
            body = dict(token=token,new_password=password,confirm_password=password)
            assert client.post("/auth/reset-password", json=body).status_code == 200
            assert client.post("/auth/reset-password", json=body).status_code == 400
            assert client.get("/auth/me").status_code == 401
            assert client.post("/auth/refresh").status_code == 401
        elif case == "audit":
            for action in ["auth.registered","auth.login_succeeded"]:
                assert database["audit_logs"].find_one({"actor_id":uid,"action":action})
        else:
            raise AssertionError("Unknown workflow")
    finally:
        for uid in ids:
            for name, key in (("auth_sessions","user_id"), ("notifications","user_id"),
                              ("password_reset_tokens","user_id"), ("reports","owner_id"),
                              ("review_results","owner_id"), ("audit_logs","actor_id"),
                              ("audit_logs","target_user_id"), ("users","_id")):
                col = database[name]
                for row in list(col.find({key:ObjectId(uid) if key == "_id" else uid})):
                    col.delete_one({"_id":row["_id"]})
