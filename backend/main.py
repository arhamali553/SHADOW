"""SHADOW backend application entry point."""

import logging
from contextlib import asynccontextmanager
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import db
from app.core.exceptions import register_exception_handlers
from app.api.routes import auth, health, root, targets, assessments, reconnaissance, vulnerabilities, ai, reporting, native, admin, notifications, project_review

logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Connect to MongoDB on startup and close on shutdown."""
    try:
        db.connect()
    except Exception as exc:
        logger.warning("Database startup unavailable (%s, %s)", settings.database_mode, type(exc).__name__)
    try:
        yield
    finally:
        db.disconnect()


_docs_enabled = settings.app_env != "production" or settings.debug

app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description="SHADOW - Standalone Native Security Assessment Platform",
    lifespan=lifespan,
    docs_url="/docs" if _docs_enabled else None,
    redoc_url="/redoc" if _docs_enabled else None,
)

# Register exception handlers first
register_exception_handlers(app)

# Add CORS middleware - environment-configurable origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "X-Shadow-CSRF"],
)

# Add trusted host middleware to prevent host header injection
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.allowed_hosts,
)


# Request size guard + Security headers middleware
@app.middleware("http")
async def security_headers_middleware(request, call_next):
    content_length = request.headers.get("content-length")
    max_bytes = 55 * 1024 * 1024 if request.url.path.startswith("/project-review/upload") else 10 * 1024 * 1024
    if content_length and content_length.isdigit() and int(content_length) > max_bytes:
        return JSONResponse(status_code=413, content={"detail": "Request payload too large."})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://cdn.jsdelivr.net; connect-src 'self'; frame-ancestors 'none'"
    return response


from pymongo.errors import PyMongoError


@app.exception_handler(PyMongoError)
async def database_error(request, exc):
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


app.include_router(root.router)
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(targets.router)
app.include_router(assessments.router)
app.include_router(reconnaissance.router)
app.include_router(vulnerabilities.router)
app.include_router(ai.router)
app.include_router(reporting.router)
app.include_router(native.router)
app.include_router(admin.router)
app.include_router(notifications.router)
app.include_router(project_review.router)


if __name__ == "__main__":
    uvicorn.run(app, host=settings.host, port=settings.port)
