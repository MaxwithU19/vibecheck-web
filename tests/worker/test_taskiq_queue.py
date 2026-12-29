from __future__ import annotations

import json
from uuid import UUID

import pytest
from taskiq_redis import RedisStreamBroker

from app.config import Settings
from app.models import ExecutionRequest, RepoRef, ScanQueueMessage
from app.queue.taskiq import (
    SCAN_TASK_NAME,
    WORKER_GROUP,
    WORKER_STREAM,
    TaskiqScanQueue,
    build_scan_broker,
)
from app.security.coalesce import lock_key

JOB_ID = UUID("00000000-0000-4000-8000-000000000001")
REPO = RepoRef(
    owner="octocat",
    name="Hello-World",
    repo_id=42,
    default_branch="main",
    sha="a" * 40,
)


def make_message() -> ScanQueueMessage:
    return ScanQueueMessage(
        job_id=JOB_ID,
        request=ExecutionRequest(
            job_id=JOB_ID,
            repo=REPO,
            offline=True,
            lock_key=lock_key(REPO.owner, REPO.name, REPO.sha),
            deadline_seconds=60,
        ),
    )


def test_broker_uses_the_redis_stream_contract(settings: Settings) -> None:
    broker = build_scan_broker(settings)

    assert isinstance(broker, RedisStreamBroker)
    assert broker.queue_name == "taskiq:stream:vibecheck:scan"
    assert broker.consumer_group_name == "taskiq:group:vibecheck-worker"
    assert broker.maxlen == 10_000
    assert WORKER_STREAM == "taskiq:stream:vibecheck:scan"
    assert WORKER_GROUP == "taskiq:group:vibecheck-worker"
    assert SCAN_TASK_NAME == "vibecheck.scan.execute"


async def test_enqueue_sends_exactly_one_scan_message(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broker = build_scan_broker(settings)
    sent = []

    async def record_kick(broker_message: object) -> None:
        sent.append(broker_message)

    monkeypatch.setattr(broker, "kick", record_kick)
    queue = TaskiqScanQueue(broker)
    message = make_message()

    await queue.enqueue(message)

    assert len(sent) == 1
    envelope = json.loads(sent[0].message)  # type: ignore[attr-defined]
    assert envelope["task_name"] == "vibecheck.scan.execute"
    assert envelope["args"] == [message.model_dump(mode="json")]
    assert envelope["kwargs"] == {}
    assert sent[0].task_name == "vibecheck.scan.execute"  # type: ignore[attr-defined]
