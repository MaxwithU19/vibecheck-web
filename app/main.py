"""Production application wiring for vibecheck-web."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from app.artifacts.postgres import PostgresArtifactStore
from app.config import Settings, get_settings
from app.db import create_engine, create_session_factory
from app.factory import create_app
from app.github import GitHubPreflight
from app.logging import configure_logging
from app.queue.taskiq import TaskiqScanQueue
from app.routes import artifacts, badge, jobs, mcp, pages, raw
from app.security.coalesce import ScanCoalescer
from app.security.rate_limit import SlidingWindowLimiter
from app.services.scan_intake import ScanIntake

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


def _build_app(settings: Settings) -> FastAPI:
    engine = create_engine(settings)
    session_factory = create_session_factory(engine)
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=5.0),
        follow_redirects=False,
    )

    artifact_store = PostgresArtifactStore(session_factory, settings)
    coalescer = ScanCoalescer(redis_client)
    limiter = SlidingWindowLimiter(redis_client)
    queue = TaskiqScanQueue.from_settings(settings)
    intake = ScanIntake(
        settings,
        artifact_store,
        coalescer,
        limiter,
        queue,
        session_factory,
        redis=redis_client,
    )
    preflight = GitHubPreflight(settings, http_client, redis_client)

    app = create_app(
        settings,
        db_engine=engine,
        session_factory=session_factory,
        redis=redis_client,
        http_client=http_client,
    )
    app.state.artifact_store = artifact_store
    app.state.scan_intake = intake
    app.state.job_repository = intake.job_repository
    app.state.github_preflight = preflight
    app.state.templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.state.http_client = http_client
    app.state.redis = redis_client

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    for router in (
        artifacts.router,
        badge.router,
        raw.router,
        mcp.router,
        jobs.router,
        pages.router,
    ):
        app.include_router(router)
    return app


@asynccontextmanager
async def _lifespan(app: FastAPI):
    try:
        yield
    finally:
        engine: Any = getattr(app.state, "db_engine", None)
        if engine is not None:
            await engine.dispose()
        redis_client: Any = getattr(app.state, "redis", None)
        if redis_client is not None:
            await redis_client.aclose()
        http_client: Any = getattr(app.state, "http_client", None)
        if http_client is not None:
            await http_client.aclose()


def create_production_app(settings: Settings | None = None) -> FastAPI:
    effective = settings or get_settings()
    configure_logging(effective)
    app = _build_app(effective)
    app.router.lifespan_context = _lifespan
    return app


app = create_production_app()
