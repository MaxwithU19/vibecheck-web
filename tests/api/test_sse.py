from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID

import fakeredis.aioredis
import httpx
import pytest

from app.config import Settings
from app.factory import create_app
from app.models import (
    JobEvent,
    RepoRef,
    ScanJob,
    ScanJobStatus,
    ScanStage,
)
from app.routes.jobs import router as jobs_router
from app.sse import JobEventPublisher, parse_last_event_id, stream_job_events

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
JOB_ID = UUID("00000000-0000-4000-8000-000000000001")
UNKNOWN_ID = UUID("00000000-0000-4000-8000-000000000099")
REPO = RepoRef(
    owner="octocat",
    name="Hello-World",
    repo_id=42,
    default_branch="main",
    sha="a" * 40,
)


def make_job(status: ScanJobStatus) -> ScanJob:
    return ScanJob(
        job_id=JOB_ID,
        repo=REPO,
        status=status,
        offline=True,
        attempts=1,
        created_at=NOW,
        started_at=NOW,
        finished_at=NOW if status in {ScanJobStatus.COMPLETE, ScanJobStatus.FAILED} else None,
        heartbeat_at=NOW if status is ScanJobStatus.RUNNING else None,
        expires_at=NOW + timedelta(hours=24),
    )


class MemoryJobRepository:
    def __init__(self, job: ScanJob | None) -> None:
        self.job = job

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        if self.job is not None and str(self.job.job_id) == str(job_id):
            return self.job
        return None


def build_app(
    settings: Settings,
    job: ScanJob | None,
    redis: fakeredis.aioredis.FakeRedis,
) -> object:
    app = create_app(settings, extra_routers=[jobs_router], redis=redis)
    app.state.job_repository = MemoryJobRepository(job)
    return app


async def seed_completed_events(redis: fakeredis.aioredis.FakeRedis) -> JobEventPublisher:
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    for stage in (
        ScanStage.PREFLIGHT,
        ScanStage.CLONING,
        ScanStage.SCANNING,
        ScanStage.MAPPING,
        ScanStage.COMPLETE,
    ):
        await publisher.publish(stage, {})
    return publisher


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, 0), ("0", 0), ("2", 2), ("-1", 0), ("not-a-number", 0)],
)
def test_last_event_id_parsing(raw: str | None, expected: int) -> None:
    assert parse_last_event_id(raw) == expected


async def test_reconnect_replays_only_newer_events(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    await seed_completed_events(redis)
    app = build_app(settings, make_job(ScanJobStatus.COMPLETE), redis)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            f"/api/jobs/{JOB_ID}/events",
            headers={"Last-Event-ID": "2", "Accept": "text/event-stream"},
        )

    body = response.text
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["connection"] == "keep-alive"
    assert response.headers["x-accel-buffering"] == "no"
    assert "id: 3" in body
    assert "id: 4" in body
    assert "id: 5" in body
    assert "id: 1" not in body
    assert "id: 2" not in body
    assert "event: complete" in body
    await redis.aclose()


async def test_invalid_last_event_id_replays_from_start(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    await seed_completed_events(redis)
    app = build_app(settings, make_job(ScanJobStatus.COMPLETE), redis)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            f"/api/jobs/{JOB_ID}/events",
            headers={"Last-Event-ID": "invalid"},
        )

    assert "id: 1" in response.text
    assert "id: 5" in response.text
    await redis.aclose()


async def test_unknown_job_and_unacceptable_accept_return_errors(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    app = build_app(settings, None, redis)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        unknown = await client.get(f"/api/jobs/{UNKNOWN_ID}/events")
        malformed = await client.get("/api/jobs/not-a-uuid/events")

    assert unknown.status_code == 404
    assert malformed.status_code == 404
    await redis.aclose()


async def test_accept_without_event_stream_is_406(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    app = build_app(settings, make_job(ScanJobStatus.RUNNING), redis)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(
            f"/api/jobs/{JOB_ID}/events",
            headers={"Accept": "application/json"},
        )

    assert response.status_code == 406
    await redis.aclose()


async def test_expired_state_emits_terminal_snapshot_and_closes(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    app = build_app(settings, make_job(ScanJobStatus.COMPLETE), redis)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get(f"/api/jobs/{JOB_ID}/events")

    assert response.status_code == 200
    assert "id: 1" in response.text
    assert "event: complete" in response.text
    assert '"result_url":"/r/octocat/Hello-World/aaaaaaa"' in response.text
    await redis.aclose()


async def test_live_terminal_event_is_streamed_and_closes(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    await publisher.publish(ScanStage.CLONING, {})
    app = build_app(settings, make_job(ScanJobStatus.RUNNING), redis)

    async def publish_terminal() -> None:
        await asyncio.sleep(0.05)
        await publisher.publish(ScanStage.COMPLETE, {"result_url": "/r/o/r/aaaaaaa"})

    publish_task = asyncio.create_task(publish_terminal())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        async with client.stream(
            "GET",
            f"/api/jobs/{JOB_ID}/events",
            headers={"Last-Event-ID": "1"},
        ) as response:
            body = "".join([chunk async for chunk in response.aiter_text()])
    await publish_task

    assert "id: 2" in body
    assert "event: complete" in body
    assert "id: 1" not in body
    await redis.aclose()


async def test_keepalive_comment_is_emitted_while_waiting() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    await publisher.publish(ScanStage.CLONING, {})
    job = make_job(ScanJobStatus.RUNNING)

    async def consume() -> list[str]:
        return [
            chunk
            async for chunk in stream_job_events(
                redis,
                JOB_ID,
                last_event_id=1,
                keepalive_seconds=0.02,
                initial_job=job,
            )
        ]

    task = asyncio.create_task(consume())
    await asyncio.sleep(0.06)
    await publisher.publish(ScanStage.COMPLETE, {"result_url": "/r/o/r/aaaaaaa"})
    chunks = await task

    assert ": keepalive\n\n" in chunks
    assert any("event: complete" in chunk for chunk in chunks)
    await redis.aclose()


async def test_live_duplicate_sequence_is_dropped() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    await publisher.publish(ScanStage.CLONING, {})
    job = make_job(ScanJobStatus.RUNNING)

    async def consume() -> list[str]:
        return [
            chunk
            async for chunk in stream_job_events(
                redis,
                JOB_ID,
                last_event_id=0,
                keepalive_seconds=0.05,
                initial_job=job,
            )
        ]

    task = asyncio.create_task(consume())
    await asyncio.sleep(0.02)
    duplicate = JobEvent(
        event=ScanStage.CLONING,
        data={},
        seq=1,
        ts=NOW,
    )
    await redis.publish(f"sse:job:{JOB_ID}", duplicate.model_dump_json())
    terminal = JobEvent(
        event=ScanStage.COMPLETE,
        data={"result_url": "/r/o/r/aaaaaaa"},
        seq=2,
        ts=NOW,
    )
    await redis.publish(f"sse:job:{JOB_ID}", terminal.model_dump_json())
    chunks = await task

    rendered = "".join(chunks)
    assert rendered.count("event: cloning") == 1
    assert rendered.count("event: complete") == 1
    await redis.aclose()
