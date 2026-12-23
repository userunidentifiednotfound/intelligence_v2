from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from .config import ROOT_DIR, get_settings
from .db import dispose_engines, get_engine, privileged_session
from .routers import admin, ai, auth, brand, breach, companies, darkweb, intelligence, providers, reports, workspace
from .services import providers as provider_service
from .services import worker as worker_module

logger = logging.getLogger("dwi")
settings = get_settings()
_startup_task: asyncio.Task | None = None

# Propagate outbound proxy to the process environment so httpx clients (collectors,
# providers, network intel, ...) route through it and the platform's origin IP stays hidden.
if settings.outbound_proxy:
    for env_name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        os.environ.setdefault(env_name, settings.outbound_proxy)
    if settings.outbound_no_proxy:
        for env_name in ("NO_PROXY", "no_proxy"):
            os.environ.setdefault(env_name, settings.outbound_no_proxy)


async def _startup_provider_checks() -> None:
    try:
        await asyncio.sleep(0.5)
        async with privileged_session() as session:
            await provider_service.run_builtin_checks(session)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # pragma: no cover
        logger.warning("Startup provider checks failed: %s", exc.__class__.__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _startup_task
    if settings.worker_enabled:
        try:
            await worker_module.worker.start()
            logger.info("Investigation worker started.")
        except Exception as exc:  # pragma: no cover
            logger.error("Investigation worker failed to start: %s", exc.__class__.__name__)
    if settings.providers_autotest:
        _startup_task = asyncio.create_task(_startup_provider_checks(), name="dwi-startup-provider-checks")
    try:
        yield
    finally:
        if _startup_task:
            _startup_task.cancel()
            try:
                await _startup_task
            except (asyncio.CancelledError, Exception):
                pass
            _startup_task = None
        if settings.worker_enabled:
            try:
                await worker_module.worker.shutdown()
            except Exception as exc:  # pragma: no cover
                logger.warning("Worker shutdown error: %s", exc.__class__.__name__)
        await dispose_engines()


app = FastAPI(
    title="DWI — Dark Web Intelligence",
    description="Domain-first company intelligence, attack surface discovery, threat intelligence and AI agent.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url=None,
)

# --- Middleware -----------------------------------------------------------------

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # CSRF defence-in-depth: reject state-changing browser requests from unknown origins.
    if request.method not in SAFE_METHODS and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin:
            host = request.headers.get("host", "")
            parsed = urlparse(origin)
            fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
            allowed = (
                fetch_site == "same-origin"
                or origin in settings.cors_origin_list
                or parsed.netloc == host
            )
            if not allowed:
                return JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected."})
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    if settings.cookie_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
    expose_headers=["Content-Disposition", "X-Password-Change-Required"],
)


# --- Routes ---------------------------------------------------------------------

app.include_router(auth.router)
app.include_router(companies.router)
app.include_router(workspace.router)
app.include_router(brand.router)
app.include_router(admin.router)
app.include_router(providers.router)
app.include_router(intelligence.router)
app.include_router(breach.router)
app.include_router(darkweb.router)
app.include_router(reports.router)
app.include_router(ai.router)


@app.get("/api/health")
async def health():
    db_ok = True
    try:
        async with get_engine().connect() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    body = {"status": "ok" if db_ok else "degraded", "app": "DWI", "version": app.version, "time": datetime.now(timezone.utc).isoformat(), "database": "ok" if db_ok else "unavailable", "worker_enabled": settings.worker_enabled}
    return JSONResponse(status_code=200 if db_ok else 503, content=body)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error. The error was logged."})


# --- Optional built frontend ----------------------------------------------------

DIST_DIR = ROOT_DIR / "frontend" / "dist"
if (DIST_DIR / "index.html").exists():
    assets_dir = DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa(full_path: str):
        if full_path.startswith("api/") or full_path == "api":
            return JSONResponse(status_code=404, content={"detail": "Not found."})
        target = (DIST_DIR / full_path).resolve()
        try:
            target.relative_to(DIST_DIR.resolve())
        except ValueError:
            return JSONResponse(status_code=404, content={"detail": "Not found."})
        if full_path and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(DIST_DIR / "index.html"))
else:
    @app.get("/", include_in_schema=False)
    async def root():
        return {"app": "DWI", "name": "Dark Web Intelligence", "status": "ok", "api": "/api/health", "docs": "/docs"}
