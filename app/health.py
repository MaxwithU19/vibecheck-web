from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

router = APIRouter()
_PROBE_TIMEOUT_SECONDS = 1.0


async def _probe_postgres(state: Any) -> None:
    engine = getattr(state, "db_engine", None)
    if engine is not None:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
        return

    session_factory = getattr(state, "session_factory", None)
    if session_factory is None:
        raise RuntimeError("postgres is not configured")
    async with session_factory() as session:
        await session.execute(text("SELECT 1"))


async def _probe_redis(state: Any) -> None:
    redis = getattr(state, "redis", None)
    if redis is None:
        connections = getattr(state, "redis_connections", None)
        redis = connections
    if redis is None:
        raise RuntimeError("redis is not configured")
    client = redis if hasattr(redis, "ping") else getattr(redis, "client", None)
    if client is None or not hasattr(client, "ping"):
        raise RuntimeError("redis client is not configured")
    await client.ping()


async def _component_status(probe: Any, state: Any) -> str:
    try:
        await asyncio.wait_for(probe(state), timeout=_PROBE_TIMEOUT_SECONDS)
    except Exception:
        return "error"
    return "ok"


@router.get("/healthz")
async def healthz() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"status": "ok"},
        headers={"Cache-Control": "no-store"},
    )


@router.get("/readyz")
async def readyz(request: Request) -> JSONResponse:
    postgres_status, redis_status = await asyncio.gather(
        _component_status(_probe_postgres, request.app.state),
        _component_status(_probe_redis, request.app.state),
    )
    ready = postgres_status == "ok" and redis_status == "ok"
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ready" if ready else "not_ready",
            "postgres": postgres_status,
            "redis": redis_status,
        },
        headers={"Cache-Control": "no-store"},
    )
