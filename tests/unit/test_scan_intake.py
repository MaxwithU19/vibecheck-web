from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import fakeredis.aioredis
import pytest

from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.models import (
    RepoRef,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
    ScanStage,
)
from app.security.coalesce import ScanCoalescer, lock_key
from app.security.rate_limit import SlidingWindowLimiter
from app.services.scan_intake import (
    ActiveJobConflict,
    RateLimitExceeded,
    ScanConflictError,
    ScanIntake,
)

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def make_repo(name: str = "Hello-World") -> RepoRef:
    return RepoRef(
        owner="octocat",
        name=name,
        repo_id=42,
        default_branch="main",
        sha="a" * 40,
    )


def make_completed_job(repo: RepoRef) -> ScanJob:
    return ScanJob(
        job_id=UUID("00000000-0000-4000-8000-000000000099"),
        repo=repo,
        status=ScanJobStatus.COMPLETE,
        offline=True,
        attempts=1,
        created_at=NOW,
        finished_at=NOW,
        expires_at=NOW + timedelta(hours=24),
    )


class MemoryJobRepository:
    def __init__(self) -> None:
        self.jobs: dict[UUID, ScanJob] = {}
        self.active: dict[tuple[str, str, str], ScanJob] = {}
        self.completed: dict[tuple[str, str, str], ScanJob] = {}
        self.insert_calls = 0

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self.active.get((owner, repo, sha))

    async def find_completed(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self.completed.get((owner, repo, sha))

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        return self.jobs.get(UUID(str(job_id)))

    async def insert(self, job: ScanJob) -> None:
        self.insert_calls += 1
        key = (job.repo.owner, job.repo.name, job.repo.sha)
        if key in self.active:
            raise ActiveJobConflict()
        self.jobs[job.job_id] = job
        self.active[key] = job

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None:
        job = self.jobs[job_id]
        failed = job.model_copy(
            update={
                "status": ScanJobStatus.FAILED,
                "error_code": error_code,
                "error_message": error_message,
                "finished_at": finished_at,
            }
        )
        self.jobs[job_id] = failed
        key = (failed.repo.owner, failed.repo.name, failed.repo.sha)
        if self.active.get(key) is not None and self.active[key].job_id == job_id:
            self.active.pop(key)


class MemoryQueue:
    def __init__(self) -> None:
        self.messages: list[ScanQueueMessage] = []

    async def enqueue(self, message: ScanQueueMessage) -> None:
        self.messages.append(message)

    async def count(self) -> int:
        return len(self.messages)


async def build_intake(
    settings: Settings,
    *,
    repo_repository: MemoryJobRepository | None = None,
    limit: int = 5,
) -> tuple[
    ScanIntake,
    MemoryQueue,
    MemoryJobRepository,
    fakeredis.aioredis.FakeRedis,
    SlidingWindowLimiter,
]:
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)
    coalescer = ScanCoalescer(redis)
    queue = MemoryQueue()
    repository = repo_repository or MemoryJobRepository()
    artifacts = MemoryArtifactStore(settings, clock=lambda: NOW)
    intake = ScanIntake(
        settings=settings,
        artifact_store=artifacts,
        coalescer=coalescer,
        limiter=limiter,
        queue=queue,
        job_repository=repository,
        redis=redis,
        clock=lambda: NOW,
        sleep=lambda _seconds: asyncio.sleep(0.001),
        fresh_rate_limit=limit,
    )
    return intake, queue, repository, redis, limiter


async def test_hundred_concurrent_requests_create_one_job(settings: Settings) -> None:
    intake, queue, repository, redis, limiter = await build_intake(settings)
    repo = make_repo()

    results = await asyncio.gather(*(intake.prepare(repo, "a" * 64) for _ in range(100)))

    assert sum(result.disposition == "queued" for result in results) == 1
    assert len({result.job.job_id for result in results}) == 1
    assert repository.insert_calls == 1
    assert await queue.count() == 1
    assert await limiter.count("scan", "a" * 64) == 1
    await redis.aclose()


async def test_coalesced_request_does_not_consume_rate_limit(settings: Settings) -> None:
    intake, queue, _repository, redis, limiter = await build_intake(settings)
    repo = make_repo()

    first = await intake.prepare(repo, "b" * 64)
    second = await intake.prepare(repo, "b" * 64)

    assert first.disposition == "queued"
    assert second.disposition == "coalesced"
    assert second.job.job_id == first.job.job_id
    assert await limiter.count("scan", "b" * 64) == 1
    assert await queue.count() == 1
    await redis.aclose()


async def test_preflight_state_is_persisted_and_published(settings: Settings) -> None:
    intake, queue, _repository, redis, _limiter = await build_intake(settings)
    published: list[tuple[str, str]] = []
    original_publish = redis.publish

    async def recording_publish(channel: str, payload: str) -> int:
        published.append((channel, payload))
        return await original_publish(channel, payload)

    redis.publish = recording_publish  # type: ignore[method-assign]
    result = await intake.prepare(make_repo(), "c" * 64)

    raw_state = await redis.get(f"job:state:{result.job.job_id}")
    assert raw_state is not None
    state = json.loads(raw_state)
    assert state["events"][0]["event"] == ScanStage.PREFLIGHT
    assert state["events"][0]["seq"] == 1
    assert state["status"] == "queued"
    assert 0 < await redis.ttl(f"job:state:{result.job.job_id}") <= 24 * 3600
    assert published == [
        (
            f"sse:job:{result.job.job_id}",
            json.dumps(state["events"][0], separators=(",", ":")),
        )
    ]
    assert await queue.count() == 1
    await redis.aclose()


async def test_queue_message_contains_pinned_request(settings: Settings) -> None:
    intake, queue, _repository, redis, _limiter = await build_intake(settings)
    repo = make_repo()

    result = await intake.prepare(repo, "d" * 64)
    message = queue.messages[0]

    assert message.job_id == result.job.job_id
    assert message.request.repo == repo
    assert message.request.offline is True
    assert message.request.lock_key == lock_key(repo.owner, repo.name, repo.sha)
    assert message.request.deadline_seconds == 60
    assert result.result_url == "/r/octocat/Hello-World/aaaaaaa"
    await redis.aclose()


async def test_rate_denial_releases_lock_and_returns_retry(settings: Settings) -> None:
    intake, queue, _repository, redis, _limiter = await build_intake(settings, limit=1)
    repo = make_repo()
    await intake.prepare(repo, "e" * 64)
    second_repo = make_repo("Other")

    with pytest.raises(RateLimitExceeded) as error:
        await intake.prepare(second_repo, "e" * 64)

    assert error.value.status_code == 429
    assert error.value.retry_after == 3600
    assert await queue.count() == 1
    assert await redis.get(lock_key(second_repo.owner, second_repo.name, second_repo.sha)) is None
    await redis.aclose()


async def test_publish_failure_marks_job_failed_and_allows_retry(
    settings: Settings,
) -> None:
    intake, queue, repository, redis, limiter = await build_intake(settings)
    repo = make_repo()
    original_publish = redis.publish

    async def failing_publish(_channel: str, _payload: str) -> int:
        raise RuntimeError("redis unavailable")

    redis.publish = failing_publish  # type: ignore[method-assign]
    with pytest.raises(Exception) as first_error:
        await intake.prepare(repo, "4" * 64)
    assert first_error.value.code == "SCAN_PUBLISH_FAILED"
    assert first_error.value.status_code == 503
    assert not repository.active
    failed = next(iter(repository.jobs.values()))
    assert failed.status == ScanJobStatus.FAILED
    assert failed.error_code == "PUBLISH_FAILED"
    assert (await redis.get(lock_key(repo.owner, repo.name, repo.sha))) is None
    assert await queue.count() == 0

    redis.publish = original_publish  # type: ignore[method-assign]
    retry = await intake.prepare(repo, "4" * 64)

    assert retry.disposition == "queued"
    assert retry.job.job_id != failed.job_id
    assert await queue.count() == 1
    assert await limiter.count("scan", "4" * 64) == 2
    await redis.aclose()


async def test_enqueue_failure_marks_job_failed_and_allows_retry(
    settings: Settings,
) -> None:
    intake, queue, repository, redis, _limiter = await build_intake(settings)
    repo = make_repo()
    original_enqueue = queue.enqueue

    async def failing_enqueue(_message: object) -> None:
        raise RuntimeError("taskiq unavailable")

    queue.enqueue = failing_enqueue  # type: ignore[method-assign]
    with pytest.raises(Exception) as first_error:
        await intake.prepare(repo, "5" * 64)
    assert first_error.value.code == "SCAN_ENQUEUE_FAILED"
    assert first_error.value.status_code == 503
    assert not repository.active
    failed = next(iter(repository.jobs.values()))
    assert failed.status == ScanJobStatus.FAILED
    assert failed.error_code == "ENQUEUE_FAILED"
    assert (await redis.get(lock_key(repo.owner, repo.name, repo.sha))) is None
    assert await queue.count() == 0

    queue.enqueue = original_enqueue  # type: ignore[method-assign]
    retry = await intake.prepare(repo, "5" * 64)

    assert retry.disposition == "queued"
    assert retry.job.job_id != failed.job_id
    assert await queue.count() == 1
    await redis.aclose()


async def test_cached_exact_sha_never_enqueues_or_consumes_rate(settings: Settings) -> None:
    repository = MemoryJobRepository()
    repo = make_repo()
    completed = make_completed_job(repo)
    repository.completed[(repo.owner, repo.name, repo.sha)] = completed
    intake, queue, _repository, redis, limiter = await build_intake(
        settings, repo_repository=repository
    )

    result = await intake.prepare(repo, "f" * 64)

    assert result.disposition == "cached"
    assert result.job == completed
    assert await queue.count() == 0
    assert await limiter.count("scan", "f" * 64) == 0
    assert await redis.get(lock_key(repo.owner, repo.name, repo.sha)) is None
    await redis.aclose()


class UniqueRaceRepository(MemoryJobRepository):
    def __init__(self, winner: ScanJob) -> None:
        super().__init__()
        self.winner = winner
        self.insert_attempted = False

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        if self.insert_attempted:
            return self.winner
        return None

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        if self.insert_attempted:
            return self.winner
        return None

    async def insert(self, job: ScanJob) -> None:
        self.insert_attempted = True
        raise ActiveJobConflict()


async def test_unique_index_race_returns_winner_without_second_enqueue(
    settings: Settings,
) -> None:
    repo = make_repo()
    winner = make_completed_job(repo).model_copy(
        update={"job_id": UUID("00000000-0000-4000-8000-000000000077")}
    )
    repository = UniqueRaceRepository(winner)
    intake, queue, _repository, redis, _limiter = await build_intake(
        settings, repo_repository=repository
    )

    result = await intake.prepare(repo, "1" * 64)

    assert result.disposition == "coalesced"
    assert result.job.job_id == winner.job_id
    assert await queue.count() == 0
    assert await redis.get(lock_key(repo.owner, repo.name, repo.sha)) is None
    await redis.aclose()


class DelayedVisibilityRepository(MemoryJobRepository):
    def __init__(self, winner: ScanJob) -> None:
        super().__init__()
        self.winner = winner
        self.lookups = 0

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        self.lookups += 1
        if self.lookups >= 3:
            return self.winner
        return None

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        self.lookups += 1
        if self.lookups >= 3:
            return self.winner
        return None


async def test_lock_holder_row_is_retried_until_visible(settings: Settings) -> None:
    repo = make_repo()
    winner = make_completed_job(repo).model_copy(
        update={"job_id": UUID("00000000-0000-4000-8000-000000000088")}
    )
    repository = DelayedVisibilityRepository(winner)
    intake, queue, _repository, redis, limiter = await build_intake(
        settings, repo_repository=repository
    )
    coalescer = ScanCoalescer(redis)
    await coalescer.acquire(repo.owner, repo.name, repo.sha, winner.job_id, 180)

    result = await intake.prepare(repo, "2" * 64)

    assert result.disposition == "coalesced"
    assert result.job.job_id == winner.job_id
    assert await queue.count() == 0
    assert await limiter.count("scan", "2" * 64) == 0
    await redis.aclose()


async def test_unresolvable_lock_returns_temporary_conflict(settings: Settings) -> None:
    repo = make_repo()
    repository = DelayedVisibilityRepository(make_completed_job(repo))
    repository.lookups = -100
    intake, _queue, _repository, redis, _limiter = await build_intake(
        settings, repo_repository=repository
    )
    coalescer = ScanCoalescer(redis)
    await coalescer.acquire(
        repo.owner,
        repo.name,
        repo.sha,
        "00000000-0000-4000-8000-000000000055",
        180,
    )

    with pytest.raises(ScanConflictError) as error:
        await intake.prepare(repo, "3" * 64)

    assert error.value.status_code == 409
    await redis.aclose()
