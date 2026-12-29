from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from uuid import UUID

import fakeredis.aioredis
import pytest

from app.models import JobEvent, JobState, ScanJobStatus, ScanStage
from app.sse import JobEventPublisher

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
JOB_ID = UUID("00000000-0000-4000-8000-000000000001")


async def test_publisher_persists_event_before_publishing(monkeypatch: pytest.MonkeyPatch) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    await publisher.publish(ScanStage.PREFLIGHT, {})
    await publisher.publish(ScanStage.CLONING, {})

    observed: list[int] = []
    original_publish = redis.publish

    async def recording_publish(channel: str, payload: str) -> int:
        raw = await redis.get(f"job:state:{JOB_ID}")
        assert raw is not None
        state = json.loads(raw)
        observed.append(state["events"][-1]["seq"])
        return await original_publish(channel, payload)

    monkeypatch.setattr(redis, "publish", recording_publish)
    event = await publisher.publish(ScanStage.SCANNING, {"artifact": "scan"})

    assert event.seq == 3
    assert observed == [3]
    state = await publisher.get_state()
    assert state is not None
    assert state.events[-1] == event
    assert 0 < await redis.ttl(f"job:state:{JOB_ID}") <= 3600
    await redis.aclose()


async def test_concurrent_publishes_assign_unique_monotonic_sequences() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)

    published = await asyncio.gather(
        *(publisher.publish(ScanStage.SCANNING, {"n": index}) for index in range(10))
    )

    assert sorted(event.seq for event in published) == list(range(1, 11))
    state = await publisher.get_state()
    assert state is not None
    assert state.seq == 10
    assert state.status == ScanJobStatus.RUNNING
    assert len(state.events) == 10
    await redis.aclose()


async def test_state_retains_only_the_last_64_events() -> None:
    redis = fakeredis.aioredis.FakeRedis()
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)

    for index in range(65):
        await publisher.publish(ScanStage.SCANNING, {"index": index})

    state = await publisher.get_state()
    assert state is not None
    assert state.seq == 65
    assert len(state.events) == 64
    assert state.events[0].seq == 2
    assert state.events[-1].seq == 65
    await redis.aclose()


def test_event_json_shape_matches_contract() -> None:
    event = JobEvent(
        event=ScanStage.MAPPING,
        data={"artifact": "map"},
        seq=4,
        ts=NOW,
    )

    assert event.model_dump_json() == (
        '{"event":"mapping","data":{"artifact":"map"},"seq":4,'
        '"ts":"2026-12-29T12:00:00Z"}'
    )


def test_state_round_trips_through_model_validation() -> None:
    state = JobState(
        job_id=JOB_ID,
        status=ScanJobStatus.QUEUED,
        seq=1,
        events=[
            JobEvent(
                event=ScanStage.PREFLIGHT,
                data={},
                seq=1,
                ts=NOW,
            )
        ],
        updated_at=NOW,
    )
    assert JobState.model_validate_json(state.model_dump_json()) == state
