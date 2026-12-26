"""Session secrets are sent only in host-only cookies. MongoDB holds digests."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import secrets

from bson import ObjectId
from fastapi import HTTPException, Request, Response
from pymongo import ReturnDocument

from app.core.config import settings
from app.core.database import db
from app.core.security import create_access_token

COOKIE = "shadow_refresh"
LIFETIME = timedelta(days=7)


def sessions():
    try:
        return db.get_collection("auth_sessions")
    except RuntimeError:
        raise HTTPException(503, "Database unavailable") from None


def now():
    return datetime.now(timezone.utc)


def digest(secret):
    return sha256(secret.encode()).hexdigest()


def guard(request: Request, *, login=False):
    origin = request.headers.get("origin")
    # Bearer-only API clients may submit login without browser credentials.
    if login and not origin and not request.headers.get("sec-fetch-site"):
        return
    if (origin not in settings.allowed_origins or origin in (None, "null", "*")
            or request.headers.get("x-shadow-csrf") != "1"):
        raise HTTPException(403, "Session request origin not allowed")


def cookie_options(request):
    return dict(path="/auth", httponly=True, samesite="strict",
                secure=settings.app_env == "production" or request.url.scheme == "https"
                or request.url.hostname not in ("localhost", "127.0.0.1", "testserver"))


def read_cookie(request):
    sid, _, raw = request.cookies.get(COOKIE, "").partition(".")
    if not ObjectId.is_valid(sid) or len(raw) != 43:
        return None
    return {"_id": ObjectId(sid), "digest": digest(raw)}


def access(user, sid):
    claims = {"sub": user["email"], "user_id": str(user["_id"]),
              "sid": str(sid), "tv": user.get("token_version")}
    return create_access_token(claims, expires_delta=timedelta(
        minutes=min(15, settings.jwt_access_token_expire_minutes)))


def issue(request, response, user):
    sid, secret = ObjectId(), secrets.token_urlsafe(32)
    token = access(user, sid)
    old = read_cookie(request)
    if old:
        sessions().delete_one(old)
    sessions().insert_one({"_id": sid, "user_id": str(user["_id"]),
                           "digest": digest(secret), "tv": user.get("token_version"),
                           "created_at": now(), "expires_at": now() + LIFETIME})
    response.set_cookie(COOKIE, f"{sid}.{secret}", max_age=int(LIFETIME.total_seconds()),
                        **cookie_options(request))
    response.headers["Cache-Control"] = "no-store"
    return token


def clear_cookie(request, status):
    response = Response(status_code=status, headers={"Cache-Control": "no-store"})
    response.delete_cookie(COOKIE, **cookie_options(request))
    return response


def rotate(request: Request, response: Response):
    guard(request)
    response.headers["Cache-Control"] = "no-store"
    match = read_cookie(request)
    if not match:
        response.status_code = 204
        return None
    secret = secrets.token_urlsafe(32)
    row = sessions().find_one_and_update(
        {**match, "expires_at": {"$gt": now()}},
        {"$set": {"digest": digest(secret), "previous": match["digest"], "rotated_at": now()}},
        return_document=ReturnDocument.AFTER)
    if not row:
        # Reuse of the last spent secret revokes its replacement.
        sessions().delete_one({"_id": match["_id"], "previous": match["digest"]})
        return clear_cookie(request, 401)
    user = db.get_collection("users").find_one({"_id": ObjectId(row["user_id"])})
    if not user or not user.get("is_active") or user.get("token_version") != row["tv"]:
        sessions().delete_one({"_id": row["_id"]})
        return clear_cookie(request, 401)
    expires = row["expires_at"].replace(tzinfo=timezone.utc)
    response.set_cookie(COOKIE, f"{row['_id']}.{secret}", expires=expires, **cookie_options(request))
    return {"access_token": access(user, row["_id"]), "token_type": "bearer"}


def logout(request: Request):
    guard(request)
    match = read_cookie(request)
    if match:
        sessions().delete_one(match)
    return clear_cookie(request, 204)


def active(payload, user):
    sid = payload.get("sid")
    if not ObjectId.is_valid(sid):
        return False
    return sessions().find_one({"_id": ObjectId(sid), "user_id": str(user["_id"]),
                                "expires_at": {"$gt": now()}}, {"_id": 1}) is not None
