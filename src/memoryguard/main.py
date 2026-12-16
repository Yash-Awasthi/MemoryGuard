"""Application factory, HTTP middleware, error envelope and health endpoint."""

from __future__ import annotations

import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .api import ApiAuthError, RateLimitError
from .api import router as api_router
from .config import Settings
from .console import router as console_router
from .db import Database
from .embeddings import Embedder, FastEmbedder
from .logging_setup import configure_logging, log_event
from .screening.engine import ScreeningEngine
from .screening.llm import classifier_from_settings
from .security import RateLimiter
from .services.audit import Actor
from .services.seed import seed_demo
from .services.tenancy import (
    ConflictError,
    NotFoundError,
    ServiceError,
    ValidationError,
    bootstrap_admin,
)

logger = logging.getLogger("memoryguard.app")


@dataclass
class AppState:
    settings: Settings
    db: Database
    engine: ScreeningEngine
    limiter: RateLimiter = field(default_factory=RateLimiter)
    started_at: float = field(default_factory=time.time)


def _error(code: str, message: str, *, details: object | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"error": {"code": code, "message": message}}
    if details is not None:
        payload["error"]["details"] = details
    return payload


def _status_for(exc: ServiceError) -> tuple[int, str]:
    if isinstance(exc, ApiAuthError):
        return 401, "unauthorized"
    if isinstance(exc, RateLimitError):
        return 429, "rate_limited"
    if isinstance(exc, NotFoundError):
        return 404, "not_found"
    if isinstance(exc, ConflictError):
        return 409, "conflict"
    if isinstance(exc, ValidationError):
        return 400, "invalid_request"
    return 400, "request_failed"


def create_app(
    settings: Settings | None = None, embedder: Embedder | None = None
) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.require_valid_secret()
    configure_logging(settings.log_level)

    db = Database(settings.database_path)
    embedder = embedder or FastEmbedder(
        model_name=settings.embedding_model, cache_dir=settings.embedding_cache_dir
    )
    engine = ScreeningEngine(
        embedder, classifier_from_settings(settings) if settings.llm_enabled else None
    )
    state = AppState(settings=settings, db=db, engine=engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db.initialize()
        with db.session() as conn:
            bootstrap_admin(conn, settings)
            if settings.seed_demo:
                result = seed_demo(conn, engine=engine, settings=settings)
                if result["generated_keys"]:
                    key_path = (
                        Path(settings.database_path).parent / "demo-api-keys.json"
                    )
                    key_path.parent.mkdir(parents=True, exist_ok=True)
                    import json

                    key_path.write_text(
                        json.dumps(result["generated_keys"], indent=2), encoding="utf-8"
                    )
                    os.chmod(key_path, 0o600)
                    log_event(logger, "demo_keys_written", path=str(key_path))
        if hasattr(embedder, "load"):
            embedder.load()
        log_event(
            logger,
            "startup",
            version=__version__,
            database=settings.database_path,
            model=embedder.name,
        )
        yield
        log_event(logger, "shutdown")

    app = FastAPI(
        title="MemoryGuard",
        version=__version__,
        description="Self-hosted memory firewall for AI agents.",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.memoryguard = state

    @app.get("/api/docs", include_in_schema=False)
    def api_docs():
        return get_swagger_ui_html(
            openapi_url="/api/openapi.json",
            title="MemoryGuard API",
            swagger_js_url="/static/swagger/swagger-ui-bundle.js",
            swagger_css_url="/static/swagger/swagger-ui.css",
            swagger_favicon_url="/static/swagger/favicon.svg",
        )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        started = time.perf_counter()
        request_id = request.headers.get("x-request-id") or secrets.token_hex(8)

        def finish(response, *, log=True):
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "same-origin"
            response.headers["Permissions-Policy"] = (
                "camera=(), microphone=(), geolocation=()"
            )
            # Signed-in pages and API responses contain memories; keep them out of browser caches.
            if not request.url.path.startswith("/static/"):
                response.headers["Cache-Control"] = "no-store"
            script_src = (
                "'self' 'unsafe-inline'"
                if request.url.path == "/api/docs"
                else "'self'"
            )
            response.headers["Content-Security-Policy"] = (
                f"default-src 'self'; script-src {script_src}; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            )
            if log and (
                request.url.path.startswith("/v1/") or request.url.path == "/healthz"
            ):
                log_event(
                    logger,
                    "http_request",
                    request_id=request_id,
                    method=request.method,
                    path=request.url.path,
                    status=response.status_code,
                    duration_ms=round((time.perf_counter() - started) * 1000, 1),
                )
            return response

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                return finish(
                    JSONResponse(
                        status_code=400,
                        content=_error(
                            "invalid_request", "Content-Length header is not a number."
                        ),
                    )
                )
            if declared_length < 0:
                return finish(
                    JSONResponse(
                        status_code=400,
                        content=_error(
                            "invalid_request",
                            "Content-Length header must not be negative.",
                        ),
                    )
                )
            if declared_length > settings.max_request_bytes:
                return finish(
                    JSONResponse(
                        status_code=413,
                        content=_error(
                            "payload_too_large",
                            f"Request body exceeds {settings.max_request_bytes} bytes.",
                        ),
                    )
                )
        elif request.method in {"POST", "PUT", "PATCH"}:
            message = "Send a Content-Length header. Streamed request bodies are not accepted."
            if request.url.path.startswith("/v1/"):
                return finish(
                    JSONResponse(
                        status_code=411, content=_error("length_required", message)
                    )
                )
            return finish(
                await _console_http_error(
                    request, StarletteHTTPException(status_code=411, detail=message)
                )
            )
        try:
            response = await call_next(request)
        except Exception:
            logger.exception(
                "unhandled_request_error",
                extra={"request_id": request_id, "path": request.url.path},
            )
            return finish(
                JSONResponse(
                    status_code=500,
                    content=_error(
                        "internal_error",
                        "An unexpected error occurred. Quote the request id when reporting it.",
                    ),
                )
            )
        return finish(response)

    @app.exception_handler(ServiceError)
    async def service_error_handler(request: Request, exc: ServiceError):
        status, code = _status_for(exc)
        if not request.url.path.startswith("/v1/"):
            return await _console_http_error(
                request,
                StarletteHTTPException(status_code=status, detail=str(exc)),
            )
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        if isinstance(exc, RateLimitError):
            headers = {"Retry-After": str(exc.retry_after)}
        return JSONResponse(
            status_code=status, content=_error(code, str(exc)), headers=headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        details = [
            {
                "field": ".".join(
                    str(part) for part in item.get("loc", []) if part != "body"
                ),
                "message": item.get("msg", ""),
            }
            for item in exc.errors()
        ]
        return JSONResponse(
            status_code=400,
            content=_error(
                "invalid_request", "The request body is not valid.", details=details
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/v1/"):
            code = {
                401: "unauthorized",
                403: "forbidden",
                404: "not_found",
                405: "method_not_allowed",
            }.get(exc.status_code, "http_error")
            return JSONResponse(
                status_code=exc.status_code,
                content=_error(code, str(exc.detail)),
                headers=exc.headers,
            )
        return await _console_http_error(request, exc)

    @app.get("/healthz", tags=["system"])
    def healthz():
        try:
            db.ping()
            vectors = db.count_vectors()
        except Exception as exc:  # noqa: BLE001 - health must report any storage failure
            log_event(logger, "health_failed", level=logging.ERROR, error=str(exc))
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unavailable",
                    "version": __version__,
                    "error": "database check failed",
                },
            )
        return {
            "status": "ok",
            "version": __version__,
            "database": "ok",
            "vectors": vectors,
            "model": embedder.name,
            "uptime_seconds": int(time.time() - state.started_at),
        }

    app.include_router(api_router)
    app.include_router(console_router)

    static_dir = Path(__file__).with_name("static")
    app.mount("/static", StaticFiles(directory=static_dir), name="static")
    return app


async def _console_http_error(request: Request, exc: StarletteHTTPException):
    from .console import render_error

    return render_error(request, exc.status_code, str(exc.detail))


def default_actor() -> Actor:
    return Actor(actor_type="system", label="system")
