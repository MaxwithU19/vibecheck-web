from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse

from app.config import Settings
from app.errors import AppError
from app.health import router as health_router

logger = logging.getLogger("vibecheck.web")


def create_app(
    settings: Settings,
    extra_routers: Iterable[APIRouter] = (),
    *,
    db_engine: Any = None,
    session_factory: Any = None,
    redis: Any = None,
    http_client: Any = None,
) -> FastAPI:
    app = FastAPI(
        title="vibecheck-web",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.db_engine = db_engine
    app.state.session_factory = session_factory
    app.state.redis = redis
    app.state.http_client = http_client

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        return response

    @app.exception_handler(AppError)
    async def app_error_handler(_request: Request, error: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=error.status_code,
            content={
                "error": {
                    "code": error.code,
                    "message": error.message,
                }
            },
            headers={"Cache-Control": "no-store", **error.headers},
        )

    @app.exception_handler(Exception)
    async def unexpected_error_handler(_request: Request, error: Exception) -> JSONResponse:
        logger.error(
            "unhandled application error",
            extra={"error_type": type(error).__name__},
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "Internal server error.",
                }
            },
        )

    app.include_router(health_router)
    for router in extra_routers:
        app.include_router(router)
    return app
