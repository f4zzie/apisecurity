"""APIsec REST API (v1). A thin transport over the application services the CLI also uses."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from apisec import __version__
from apisec.config.settings import get_settings
from apisec.domain.errors import ApisecError
from apisec.infrastructure import observability as obs
from apisec_api.bodylimit import BodyLimitMiddleware
from apisec_api.routers import ai, core, projects, research

log = logging.getLogger("apisec.api")
API_PREFIX = "/api/v1"
DESCRIPTION = """
Reconnaissance API for systems you are authorised to test.

**Security testing: NOT IMPLEMENTED / NOT RUN.** This API discovers, imports, normalises and
validates API endpoints. It does not execute vulnerability checks; the `findings` resource is
reserved and always empty.

Authenticate with `POST /api/v1/auth/login`, then send `Authorization: Bearer <token>`.
Errors have the shape `{"error": {"code": "...", "message": "...", "details": {...}}}`.
"""


def bootstrap() -> None:
    """Prepare the schema (SQLite only; PostgreSQL uses Alembic) and the first administrator."""
    from sqlalchemy import func, select

    from apisec.application import access
    from apisec.infrastructure.db import models as m
    from apisec.infrastructure.db.session import create_all, session_scope

    s = get_settings()
    if s.is_sqlite:
        create_all()
    with session_scope() as db:
        if s.bootstrap_admin_email and s.bootstrap_admin_password and not db.scalar(select(func.count()).select_from(m.User)):
            access.create_user(db, s.bootstrap_admin_email, s.bootstrap_admin_password, superuser=True)
            log.info("bootstrap administrator created", extra={"email": s.bootstrap_admin_email})


def _embedded_worker(stop: threading.Event) -> None:
    from apisec.engine.worker import process_one

    while not stop.is_set():
        try:
            process_one(0.5)
        except Exception:  # noqa: BLE001 - keep the worker loop alive
            log.exception("embedded worker error")
            time.sleep(1)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    s = get_settings()
    obs.configure_logging(s.log_level, s.log_json)
    bootstrap()
    stop = threading.Event()
    worker = None
    if s.embedded_worker == "on" or (s.embedded_worker == "auto" and not s.redis_url):
        # Single-process mode: without Redis there is no separate worker to pick scans up.
        worker = threading.Thread(target=_embedded_worker, args=(stop,), daemon=True, name="apisec-embedded-worker")
        worker.start()
    yield
    stop.set()
    if worker is not None:
        worker.join(timeout=5)


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="APIsec", version=__version__, description=DESCRIPTION, lifespan=lifespan,
                  docs_url=f"{API_PREFIX}/docs", openapi_url=f"{API_PREFIX}/openapi.json", redoc_url=None)  # fmt: skip
    # Largest legitimate body: an import file plus multipart framing.
    app.add_middleware(BodyLimitMiddleware, max_bytes=s.max_import_bytes + 1024 * 1024)
    if s.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=s.cors_origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Authorization", "Content-Type"])  # fmt: skip

    @app.middleware("http")
    async def context(request: Request, call_next):  # type: ignore[no-untyped-def]
        trace = obs.adopt_traceparent(request.headers.get("traceparent"))
        start = time.monotonic()
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers["X-Trace-Id"] = trace
        if request.url.path.startswith(API_PREFIX):
            response.headers.setdefault("Cache-Control", "no-store")
            # method, path and status only: never headers, query strings or bodies
            log.info("request", extra={"method": request.method, "path": request.url.path, "status": response.status_code,
                                       "duration_ms": round((time.monotonic() - start) * 1000, 1),
                                       "actor": getattr(request.state, "actor", None)})  # fmt: skip
        return response

    @app.exception_handler(ApisecError)
    async def apisec_error(_: Request, exc: ApisecError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if exc.http_status == 401 else None
        return JSONResponse({"error": exc.to_dict()}, status_code=exc.http_status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [{"path": ".".join(str(p) for p in e["loc"]), "error": e["msg"]} for e in exc.errors()]
        return JSONResponse(
            {"error": {"code": "validation_failed", "message": "request is invalid", "details": {"errors": errors}}}, status_code=422
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse({"error": {"code": code, "message": str(exc.detail), "details": {}}}, status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error")
        return JSONResponse(
            {"error": {"code": "internal_error", "message": "internal error", "details": {"trace_id": obs.trace_id_var.get()}}},
            status_code=500,
        )

    app.include_router(core.router, prefix=API_PREFIX)
    app.include_router(projects.router, prefix=API_PREFIX)
    app.include_router(research.router, prefix=API_PREFIX)
    app.include_router(ai.router, prefix=API_PREFIX)

    @app.get("/metrics", include_in_schema=False)
    def metrics(request: Request) -> PlainTextResponse:
        token = get_settings().metrics_token
        if not token or request.headers.get("authorization") != f"Bearer {token}":
            return PlainTextResponse("metrics require APISEC_METRICS_TOKEN\n", status_code=403)
        return PlainTextResponse(obs.render_metrics(), media_type="text/plain; version=0.0.4")

    dist = Path(s.dashboard_dir) if s.dashboard_dir else Path(__file__).resolve().parents[3] / "dashboard" / "dist"
    if (dist / "index.html").is_file():
        root = dist.resolve()

        @app.get("/{path:path}", include_in_schema=False)
        def dashboard(path: str) -> FileResponse:
            """Serve the built dashboard; unknown paths fall back to the SPA entry point."""
            if path.startswith("api/"):
                raise StarletteHTTPException(404, "not found")
            candidate = (root / path).resolve()
            if path and candidate.is_file() and candidate.is_relative_to(root):
                return FileResponse(candidate)
            return FileResponse(root / "index.html", headers={
                "Cache-Control": "no-cache",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            })  # fmt: skip

    return app


def run() -> None:
    import uvicorn

    s = get_settings()
    uvicorn.run("apisec_api.main:create_app", factory=True, host=s.api_host, port=s.api_port, log_config=None)
