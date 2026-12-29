from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID

import fakeredis.aioredis

from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.models import (
    ArtifactKind,
    ExecutionRequest,
    ExecutionResult,
    LensScores,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
    ScanStage,
    SeverityCounts,
)
from app.security.coalesce import ScanCoalescer
from app.security.rate_limit import SlidingWindowLimiter
from app.services.scan_intake import ScanIntake
from app.sse import JobEventPublisher
from app.worker.pipeline import run_scan_job

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
REPO = RepoRef(
    owner="octocat",
    name="Hello-World",
    repo_id=42,
    default_branch="main",
    sha="a" * 40,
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
        self.jobs[job_id] = job.model_copy(
            update={
                "status": ScanJobStatus.FAILED,
                "error_code": error_code,
                "error_message": error_message,
                "finished_at": finished_at,
            }
        )
        self.active.pop((job.repo.owner, job.repo.name, job.repo.sha), None)


class MemoryQueue:
    def __init__(self) -> None:
        self.messages: list[ScanQueueMessage] = []

    async def enqueue(self, message: ScanQueueMessage) -> None:
        self.messages.append(message)


class CountingExecutor:
    def __init__(self) -> None:
        self.clones = 0
        self.handoffs: list[ScanStage] = []

    async def execute_scan(
        self,
        req: ExecutionRequest,
        progress_cb: object,
    ) -> ExecutionResult:
        self.clones += 1
        for stage in (
            ScanStage.CLONING,
            ScanStage.SCANNING,
            ScanStage.MAPPING,
            ScanStage.BRIEFING,
            ScanStage.SAVING,
        ):
            self.handoffs.append(stage)
            await progress_cb(stage, {})  # type: ignore[operator]
        return ExecutionResult(
            job_id=req.job_id,
            status=ScanJobStatus.COMPLETE,
            repo=req.repo,
            artifacts={kind: f"{kind.value}:{req.repo.sha}".encode() for kind in ArtifactKind},
            summary=RepoSummary(
                owner=req.repo.owner,
                repo=req.repo.name,
                sha=req.repo.sha,
                short_sha=req.repo.short_sha,
                schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
                generated_at=NOW,
                verdict=ReadinessVerdict.READY,
                readiness_label="READY TO SHIP",
                finding_count=0,
                severity_counts=SeverityCounts(fix_now=0, fix_soon=0, minor=0),
                lens_scores=LensScores(
                    reliability=90,
                    boundaries=90,
                    architecture=90,
                    ops=90,
                ),
                artifact_kinds=list(ArtifactKind),
                incomplete=False,
                warnings=[],
            ),
            duration_ms=5,
        )


async def test_ten_concurrent_requests_coalesce_to_one_execution(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    coalescer = ScanCoalescer(redis)
    limiter = SlidingWindowLimiter(redis)
    repository = MemoryJobRepository()
    queue = MemoryQueue()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    intake = ScanIntake(
        settings=settings,
        artifact_store=store,
        coalescer=coalescer,
        limiter=limiter,
        queue=queue,
        job_repository=repository,
        redis=redis,
        clock=lambda: NOW,
        fresh_rate_limit=100,
    )

    results = await asyncio.gather(
        *(intake.prepare(REPO, "a" * 64) for _ in range(10))
    )

    assert sum(result.disposition == "queued" for result in results) == 1
    assert sum(result.disposition == "coalesced" for result in results) == 9
    assert len({result.job.job_id for result in results}) == 1
    assert len(queue.messages) == 1
    assert await limiter.count("scan", "a" * 64) == 1

    message = queue.messages[0]
    publisher = JobEventPublisher(
        redis,
        message.job_id,
        ttl_seconds=settings.artifact_ttl_hours * 3600,
        clock=lambda: NOW,
    )
    executor = CountingExecutor()
    result = await run_scan_job(
        message,
        executor,
        store,
        publisher,
        coalescer=coalescer,
        clock=lambda: NOW,
    )

    assert result.status == ScanJobStatus.COMPLETE
    assert executor.clones == 1
    assert executor.handoffs == [
        ScanStage.CLONING,
        ScanStage.SCANNING,
        ScanStage.MAPPING,
        ScanStage.BRIEFING,
        ScanStage.SAVING,
    ]
    state = await publisher.get_state()
    assert state is not None
    assert [event.event for event in state.events] == [
        ScanStage.PREFLIGHT,
        ScanStage.CLONING,
        ScanStage.SCANNING,
        ScanStage.MAPPING,
        ScanStage.BRIEFING,
        ScanStage.SAVING,
        ScanStage.COMPLETE,
    ]
    assert all(result.job.job_id == state.job_id for result in results)
    assert await store.count_artifacts(message.job_id) == 9
    await redis.aclose()
