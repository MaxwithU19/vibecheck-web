from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

import fakeredis.aioredis

from app.artifacts.memory import MemoryArtifactStore
from app.config import Settings
from app.executor.base import ScanExecutionError
from app.models import (
    ArtifactKind,
    ExecutionRequest,
    ExecutionResult,
    LensScores,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
    ScanStage,
    SeverityCounts,
)
from app.security.coalesce import ScanCoalescer, lock_key
from app.sse import JobEventPublisher
from app.worker.pipeline import run_scan_job

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
JOB_ID = UUID("00000000-0000-4000-8000-000000000001")
REPO = RepoRef(
    owner="octocat",
    name="Hello-World",
    repo_id=42,
    default_branch="main",
    sha="a" * 40,
)


def make_message() -> ScanQueueMessage:
    request = ExecutionRequest(
        job_id=JOB_ID,
        repo=REPO,
        offline=True,
        lock_key=lock_key(REPO.owner, REPO.name, REPO.sha),
        deadline_seconds=60,
    )
    return ScanQueueMessage(job_id=JOB_ID, request=request)


def make_summary() -> RepoSummary:
    return RepoSummary(
        owner=REPO.owner,
        repo=REPO.name,
        sha=REPO.sha,
        short_sha=REPO.short_sha,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=NOW,
        verdict=ReadinessVerdict.READY,
        readiness_label="READY TO SHIP",
        finding_count=0,
        severity_counts=SeverityCounts(fix_now=0, fix_soon=0, minor=0),
        lens_scores=LensScores(reliability=90, boundaries=90, architecture=90, ops=90),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


def make_artifacts() -> dict[ArtifactKind, bytes]:
    return {kind: f"content:{kind.value}".encode() for kind in ArtifactKind}


class QueueExecutor:
    def __init__(self, *, failure: str | None = None, raise_timeout: bool = False) -> None:
        self.failure = failure
        self.raise_timeout = raise_timeout
        self.calls = 0
        self.progress: list[ScanStage] = []

    async def execute_scan(
        self,
        req: ExecutionRequest,
        progress_cb: object,
    ) -> ExecutionResult:
        self.calls += 1
        stages = [
            ScanStage.CLONING,
            ScanStage.SCANNING,
            ScanStage.MAPPING,
            ScanStage.BRIEFING,
            ScanStage.SAVING,
        ]
        for stage in stages:
            self.progress.append(stage)
            data = (
                {} if stage in {ScanStage.CLONING, ScanStage.SAVING} else {"artifact": stage.value}
            )
            await progress_cb(stage, data)  # type: ignore[operator]
        if self.raise_timeout:
            raise ScanExecutionError("SCAN_TIMEOUT", "Scan exceeded the 60 second deadline.")
        if self.failure is not None:
            return ExecutionResult(
                job_id=req.job_id,
                status=ScanJobStatus.FAILED,
                repo=req.repo,
                duration_ms=5,
                error_code=self.failure,
                error_message="Scan failed.",
            )
        return ExecutionResult(
            job_id=req.job_id,
            status=ScanJobStatus.COMPLETE,
            repo=req.repo,
            artifacts=make_artifacts(),
            summary=make_summary(),
            duration_ms=5,
        )


class WorkerMemoryRepository:
    def __init__(self, job: ScanJob | None) -> None:
        self.job = job
        self.marked_running = False
        self.heartbeats: list[datetime] = []
        self.failed: tuple[str, str, datetime] | None = None

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        if self.job is not None and str(self.job.job_id) == str(job_id):
            return self.job
        return None

    async def mark_running(
        self,
        job_id: UUID,
        started_at: datetime,
        heartbeat_at: datetime,
    ) -> ScanJob | None:
        if self.job is None or self.job.job_id != job_id:
            return None
        self.marked_running = True
        self.job = self.job.model_copy(
            update={
                "status": ScanJobStatus.RUNNING,
                "started_at": started_at,
                "heartbeat_at": heartbeat_at,
            }
        )
        return self.job

    async def mark_heartbeat(self, job_id: UUID, timestamp: datetime) -> None:
        if self.job is not None and self.job.job_id == job_id:
            self.heartbeats.append(timestamp)
            self.job = self.job.model_copy(update={"heartbeat_at": timestamp})

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None:
        self.failed = (error_code, error_message, finished_at)
        if self.job is not None and self.job.job_id == job_id:
            self.job = self.job.model_copy(
                update={
                    "status": ScanJobStatus.FAILED,
                    "error_code": error_code,
                    "error_message": error_message,
                    "finished_at": finished_at,
                }
            )


def make_job() -> ScanJob:
    return ScanJob(
        job_id=JOB_ID,
        repo=REPO,
        status=ScanJobStatus.QUEUED,
        offline=True,
        attempts=1,
        created_at=NOW,
        expires_at=NOW + timedelta(hours=24),
    )


async def test_pipeline_persists_all_artifacts_before_complete(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    executor = QueueExecutor()
    repository = WorkerMemoryRepository(make_job())
    coalescer = ScanCoalescer(redis)
    await coalescer.acquire(REPO.owner, REPO.name, REPO.sha, JOB_ID, 5)

    result = await run_scan_job(
        make_message(),
        executor,
        store,
        publisher,
        job_repository=repository,
        coalescer=coalescer,
        lock_ttl_seconds=180,
        clock=lambda: NOW,
    )

    assert result.status == ScanJobStatus.COMPLETE
    assert repository.marked_running is True
    summary = await store.get_latest_summary(REPO.owner, REPO.name)
    assert summary is not None
    assert set(summary.artifact_kinds) == set(ArtifactKind)
    assert await store.count_artifacts(JOB_ID) == 9
    state = await publisher.get_state()
    assert state is not None
    assert state.status == ScanJobStatus.COMPLETE
    assert [event.event for event in state.events] == [
        ScanStage.CLONING,
        ScanStage.SCANNING,
        ScanStage.MAPPING,
        ScanStage.BRIEFING,
        ScanStage.SAVING,
        ScanStage.COMPLETE,
    ]
    assert state.events[-1].data == {
        "result_url": "/r/octocat/Hello-World/aaaaaaa",
        "summary_url": "/api/r/octocat/Hello-World/aaaaaaa/summary.json",
        "artifact_kinds": [kind.value for kind in ArtifactKind],
    }
    ttl = await redis.ttl(lock_key(REPO.owner, REPO.name, REPO.sha))
    assert ttl == -2
    await redis.aclose()


async def test_running_job_renews_lock_after_each_stage(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    repository = WorkerMemoryRepository(make_job())
    coalescer = ScanCoalescer(redis)
    await coalescer.acquire(REPO.owner, REPO.name, REPO.sha, JOB_ID, 5)

    await run_scan_job(
        make_message(),
        QueueExecutor(),
        store,
        publisher,
        job_repository=repository,
        coalescer=coalescer,
        lock_ttl_seconds=180,
        clock=lambda: NOW,
    )

    assert repository.marked_running is True
    assert repository.heartbeats
    state = await publisher.get_state()
    assert state is not None
    assert state.events[-1].event == ScanStage.COMPLETE
    await redis.aclose()


async def test_failure_marks_job_and_does_not_publish_complete(
    settings: Settings,
) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    repository = WorkerMemoryRepository(make_job())

    result = await run_scan_job(
        make_message(),
        QueueExecutor(failure="SCAN_FAILED"),
        store,
        publisher,
        job_repository=repository,
        clock=lambda: NOW,
    )

    assert result.status == ScanJobStatus.FAILED
    assert repository.failed == ("SCAN_FAILED", "Scan failed.", NOW)
    assert await store.count_artifacts(JOB_ID) == 0
    state = await publisher.get_state()
    assert state is not None
    assert state.status == ScanJobStatus.FAILED
    assert state.events[-1].event == ScanStage.FAILED
    assert state.events[-1].data == {
        "code": "SCAN_FAILED",
        "message": "Scan failed.",
        "retryable": False,
    }
    assert ScanStage.COMPLETE not in [event.event for event in state.events]
    await redis.aclose()


async def test_executor_timeout_is_a_terminal_failure(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    repository = WorkerMemoryRepository(make_job())

    result = await run_scan_job(
        make_message(),
        QueueExecutor(raise_timeout=True),
        store,
        publisher,
        job_repository=repository,
        clock=lambda: NOW,
    )

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "SCAN_TIMEOUT"
    assert repository.failed is not None
    assert repository.failed[0] == "SCAN_TIMEOUT"
    state = await publisher.get_state()
    assert state is not None
    assert state.events[-1].event == ScanStage.FAILED
    assert state.events[-1].data["code"] == "SCAN_TIMEOUT"
    await redis.aclose()


async def test_message_is_rejected_when_db_job_is_missing(settings: Settings) -> None:
    redis = fakeredis.aioredis.FakeRedis()
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    publisher = JobEventPublisher(redis, JOB_ID, ttl_seconds=3600, clock=lambda: NOW)
    executor = QueueExecutor()
    repository = WorkerMemoryRepository(None)

    result = await run_scan_job(
        make_message(),
        executor,
        store,
        publisher,
        job_repository=repository,
        clock=lambda: NOW,
    )

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "JOB_NOT_FOUND"
    assert executor.calls == 0
    assert await publisher.get_state() is None
    await redis.aclose()


async def test_bundle_contains_exact_nine_artifacts(settings: Settings) -> None:
    msg = make_message()
    bundle = ScanBundle(
        job_id=msg.job_id,
        repo=msg.request.repo,
        artifacts=make_artifacts(),
        summary=make_summary(),
    )
    store = MemoryArtifactStore(settings, clock=lambda: NOW)
    job = make_job()
    await store.put_bundle(job, bundle)

    assert await store.count_artifacts(JOB_ID) == len(ArtifactKind) == 9
