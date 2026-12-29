from __future__ import annotations

import asyncio

import httpx

from app.config import Settings
from app.factory import create_app


class HealthyConnection:
    async def __aenter__(self) -> HealthyConnection:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def execute(self, _statement: object) -> None:
        return None


class HealthyEngine:
    def __init__(self) -> None:
        self.connect_calls = 0

    def connect(self) -> HealthyConnection:
        self.connect_calls += 1
        return HealthyConnection()


class BrokenConnection:
    async def __aenter__(self) -> BrokenConnection:
        raise RuntimeError("postgresql://user:db-secret@internal/db is unavailable")

    async def __aexit__(self, *_args: object) -> None:
        return None


class BrokenEngine:
    def __init__(self) -> None:
        self.connect_calls = 0

    def connect(self) -> BrokenConnection:
        self.connect_calls += 1
        return BrokenConnection()


class HealthyRedis:
    async def ping(self) -> bool:
        return True


class BrokenRedis:
    def __init__(self, message: str = "redis://:secret@internal/0 failed") -> None:
        self.message = message

    async def ping(self) -> bool:
        raise RuntimeError(self.message)


class SlowRedis:
    async def ping(self) -> bool:
        await asyncio.sleep(5)
        return True


async def _client(
    settings: Settings,
    *,
    engine: object = None,
    redis: object = None,
) -> httpx.AsyncClient:
    app = create_app(settings, db_engine=engine, redis=redis)
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    )


async def test_healthz_does_not_touch_dependencies(settings: Settings) -> None:
    engine = BrokenEngine()
    redis = BrokenRedis()
    async with await _client(settings, engine=engine, redis=redis) as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["cache-control"] == "no-store"
    assert engine.connect_calls == 0


async def test_readyz_reports_ready_when_both_dependencies_respond(
    settings: Settings,
) -> None:
    async with await _client(settings, engine=HealthyEngine(), redis=HealthyRedis()) as client:
        response = await client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "postgres": "ok", "redis": "ok"}
    assert response.headers["cache-control"] == "no-store"


async def test_readyz_fails_closed_without_redis(settings: Settings) -> None:
    async with await _client(settings, engine=HealthyEngine(), redis=BrokenRedis()) as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "postgres": "ok",
        "redis": "error",
    }
    assert "redis://" not in response.text
    assert "secret" not in response.text


async def test_readyz_fails_closed_without_postgres(settings: Settings) -> None:
    async with await _client(settings, engine=BrokenEngine(), redis=HealthyRedis()) as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "postgres": "error",
        "redis": "ok",
    }
    assert "db-secret" not in response.text


async def test_readyz_treats_missing_dependencies_as_unready(
    settings: Settings,
) -> None:
    async with await _client(settings) as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "postgres": "error",
        "redis": "error",
    }


async def test_readyz_bounds_slow_dependency_probes(settings: Settings) -> None:
    async with await _client(settings, engine=HealthyEngine(), redis=SlowRedis()) as client:
        response = await client.get("/readyz")

    assert response.status_code == 503
    assert response.json()["redis"] == "error"
