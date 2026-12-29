from __future__ import annotations

import asyncio
import hashlib
import hmac
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import fakeredis.aioredis
import httpx

from app.artifacts.memory import MemoryArtifactStore
from app.models import RepoRef, ScanJob, ScanJobStatus, ScanQueueMessage
from app.security.coalesce import ScanCoalescer
from app.security.rate_limit import RateLimitDecision, SlidingWindowLimiter
from app.services.scan_intake import ScanIntake

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
SHA = "a" * 40


class MultiRepoPreflight:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def resolve(self, owner: str, name: str) -> RepoRef:
        self.calls.append((owner, name))
        return RepoRef(
            owner=owner,
            name=name,
            repo_id=100 + len(self.calls),
            default_branch="main",
            sha=SHA,
        )


class MemoryJobRepository:
    def __init__(self) -> None:
        self.jobs: dict[UUID, ScanJob] = {}
        self.active: dict[tuple[str, str, str], ScanJob] = {}

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self.active.get((owner, repo, sha))

    async def find_completed(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return None

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        return self.jobs.get(UUID(str(job_id)))

    async def insert(self, job: ScanJob) -> None:
        key = (job.repo.owner, job.repo.name, job.repo.sha)
        if key in self.active:
            raise RuntimeError("duplicate active job")
        self.jobs[job.job_id] = job
        self.active[key] = job

    async def mark_failed(
        self,
        job_id: UUID,
        _error_code: str,
        _error_message: str,
        finished_at: datetime,
    ) -> None:
        job = self.jobs[job_id]
        self.jobs[job_id] = job.model_copy(
            update={
                "status": ScanJobStatus.FAILED,
                "finished_at": finished_at,
                "expires_at": finished_at + timedelta(hours=24),
            }
        )


class RecordingQueue:
    def __init__(self) -> None:
        self.messages: list[ScanQueueMessage] = []

    async def enqueue(self, message: ScanQueueMessage) -> None:
        self.messages.append(message)


class RecordingLimiter:
    def __init__(self) -> None:
        self.ip_hashes: list[str] = []

    async def allow(
        self,
        _scope: str,
        ip_hash: str,
        _limit: int,
        _window_seconds: int | float,
    ) -> RateLimitDecision:
        self.ip_hashes.append(ip_hash)
        return RateLimitDecision(True, 1, 0)


async def _wire_intake(
    redteam_factory: Any,
    *,
    limit: int,
) -> tuple[Any, ScanIntake, RecordingQueue, fakeredis.aioredis.FakeRedis]:
    harness = await redteam_factory()
    redis = fakeredis.aioredis.FakeRedis()
    limiter = SlidingWindowLimiter(redis)
    queue = RecordingQueue()
    repository = MemoryJobRepository()
    intake = ScanIntake(
        settings=harness.settings.model_copy(update={"rate_fresh_scans_per_hour": limit}),
        artifact_store=MemoryArtifactStore(harness.settings, clock=lambda: NOW),
        coalescer=ScanCoalescer(redis),
        limiter=limiter,
        queue=queue,
        job_repository=repository,
        redis=redis,
        clock=lambda: NOW,
        sleep=lambda _seconds: asyncio.sleep(0),
        fresh_rate_limit=limit,
    )
    harness.app.state.scan_intake = intake
    harness.app.state.github_preflight = MultiRepoPreflight()
    return harness, intake, queue, redis


async def test_burst_coalesces_and_rate_limits_fresh_repositories(
    redteam_factory: Any,
) -> None:
    harness, _intake, queue, redis = await _wire_intake(redteam_factory, limit=2)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=harness.app),
            base_url="http://localhost:8000",
        ) as client:
            responses = await asyncio.gather(
                *(
                    client.post(
                        "/api/scans",
                        json={"repo_url": "https://github.com/octocat/Hello-World"},
                    )
                    for _ in range(40)
                )
            )
            assert [response.status_code for response in responses] == [202] * 40
            assert len({response.json()["job_id"] for response in responses}) == 1
            assert len(queue.messages) == 1

            second_repo = await client.post(
                "/api/scans",
                json={"repo_url": "https://github.com/octocat/Second-Repo"},
            )
            rate_limited = await client.post(
                "/api/scans",
                json={"repo_url": "https://github.com/octocat/Third-Repo"},
            )

        assert second_repo.status_code == 202
        assert len(queue.messages) == 2
        assert rate_limited.status_code == 429
        assert rate_limited.json()["error"]["code"] == "RATE_LIMITED"
        assert int(rate_limited.headers["retry-after"]) >= 1
        assert len(queue.messages) == 2
    finally:
        await redis.aclose()


async def test_forwarded_client_ip_uses_rightmost_untrusted_hop(
    redteam_factory: Any,
) -> None:
    harness = await redteam_factory()
    limiter = RecordingLimiter()
    harness.app.state.mcp_rate_limiter = limiter
    forwarded = "198.51.100.23, 203.0.113.9"
    expected = hmac.new(
        harness.settings.ip_hash_secret.encode("utf-8"),
        b"203.0.113.9",
        hashlib.sha256,
    ).hexdigest()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        scan = await client.post(
            "/api/scans",
            headers={"X-Forwarded-For": forwarded},
            json={"repo_url": "https://github.com/octocat/Hello-World"},
        )
        url_swap = await client.get(
            "/octocat/Hello-World",
            headers={"X-Forwarded-For": forwarded},
            follow_redirects=False,
        )
        mcp = await client.post(
            "/mcp",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Forwarded-For": forwarded,
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )

    assert scan.status_code == 202
    assert url_swap.status_code == 303
    assert mcp.status_code == 200
    assert [call[1] for call in harness.intake.calls] == [expected, expected]
    assert limiter.ip_hashes == [expected]
