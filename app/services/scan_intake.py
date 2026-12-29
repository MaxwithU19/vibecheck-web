from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.artifacts.base import ArtifactStore
from app.config import Settings
from app.db import ScanJobRow
from app.errors import AppError
from app.models import (
    ExecutionRequest,
    JobEvent,
    JobState,
    RepoRef,
    ScanIntakeResult,
    ScanJob,
    ScanJobStatus,
    ScanQueueMessage,
    ScanStage,
)
from app.queue.base import ScanQueue
from app.security.coalesce import ScanCoalescer, lock_key
from app.security.rate_limit import SlidingWindowLimiter


class ActiveJobConflict(Exception):
    pass


class ScanConflictError(AppError):
    def __init__(self) -> None:
        super().__init__(
            "SCAN_CONFLICT",
            "A scan for this commit is already starting.",
            409,
        )


class RateLimitExceeded(AppError):
    def __init__(self, retry_after: int) -> None:
        super().__init__(
            "RATE_LIMITED",
            "Rate limit exceeded.",
            429,
            retry_after=retry_after,
        )


class JobRepository(Protocol):
    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None: ...

    async def find_completed(self, owner: str, repo: str, sha: str) -> ScanJob | None: ...

    async def get_job(self, job_id: UUID | str) -> ScanJob | None: ...

    async def insert(self, job: ScanJob) -> None: ...

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None: ...


def _row_to_job(row: ScanJobRow) -> ScanJob:
    return ScanJob(
        job_id=row.job_id,
        repo=RepoRef(
            owner=row.owner,
            name=row.repo,
            repo_id=row.repo_id,
            default_branch=row.default_branch,
            sha=row.sha.strip(),
        ),
        status=ScanJobStatus(row.status),
        offline=row.offline,
        attempts=row.attempts,
        created_at=row.created_at,
        started_at=row.started_at,
        finished_at=row.finished_at,
        heartbeat_at=row.heartbeat_at,
        expires_at=row.expires_at,
        error_code=row.error_code,
        error_message=row.error_message,
    )


class SqlAlchemyJobRepository:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock or (lambda: datetime.now(UTC))

    async def find_active(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        statement = (
            select(ScanJobRow)
            .where(
                ScanJobRow.owner == owner,
                ScanJobRow.repo == repo,
                ScanJobRow.sha == sha,
                ScanJobRow.status.in_([ScanJobStatus.QUEUED.value, ScanJobStatus.RUNNING.value]),
            )
            .order_by(ScanJobRow.created_at.desc())
            .limit(1)
        )
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        return _row_to_job(row) if row is not None else None

    async def find_completed(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        now = self._clock()
        statement = (
            select(ScanJobRow)
            .where(
                ScanJobRow.owner == owner,
                ScanJobRow.repo == repo,
                ScanJobRow.sha == sha,
                ScanJobRow.status == ScanJobStatus.COMPLETE.value,
                ScanJobRow.expires_at > now,
            )
            .order_by(ScanJobRow.finished_at.desc())
            .limit(1)
        )
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        return _row_to_job(row) if row is not None else None

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        try:
            parsed = job_id if isinstance(job_id, UUID) else UUID(str(job_id))
        except ValueError:
            return None
        statement = select(ScanJobRow).where(ScanJobRow.job_id == parsed)
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        return _row_to_job(row) if row is not None else None

    async def insert(self, job: ScanJob) -> None:
        row = ScanJobRow(
            job_id=job.job_id,
            owner=job.repo.owner,
            repo=job.repo.name,
            repo_id=job.repo.repo_id,
            default_branch=job.repo.default_branch,
            sha=job.repo.sha,
            source_url=job.repo.canonical_url,
            status=job.status.value,
            offline=job.offline,
            attempts=job.attempts,
            error_code=job.error_code,
            error_message=job.error_message,
            created_at=job.created_at,
            started_at=job.started_at,
            finished_at=job.finished_at,
            heartbeat_at=job.heartbeat_at,
            expires_at=job.expires_at,
        )
        try:
            async with self._session_factory() as session:
                async with session.begin():
                    session.add(row)
        except IntegrityError as error:
            raise ActiveJobConflict() from error

    async def mark_failed(
        self,
        job_id: UUID,
        error_code: str,
        error_message: str,
        finished_at: datetime,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                await session.execute(
                    update(ScanJobRow)
                    .where(
                        ScanJobRow.job_id == job_id,
                        ScanJobRow.status.in_(
                            [ScanJobStatus.QUEUED.value, ScanJobStatus.RUNNING.value]
                        ),
                    )
                    .values(
                        status=ScanJobStatus.FAILED.value,
                        error_code=error_code,
                        error_message=error_message,
                        finished_at=finished_at,
                    )
                )


class ScanIntake:
    def __init__(
        self,
        settings: Settings,
        artifact_store: ArtifactStore,
        coalescer: ScanCoalescer,
        limiter: SlidingWindowLimiter,
        queue: ScanQueue,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        *,
        job_repository: JobRepository | None = None,
        redis: Any = None,
        clock: Callable[[], datetime] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        fresh_rate_limit: int | None = None,
    ) -> None:
        if job_repository is None:
            if session_factory is None:
                raise ValueError("session_factory or job_repository is required")
            job_repository = SqlAlchemyJobRepository(session_factory, clock=clock)
        self.settings = settings
        self.artifact_store = artifact_store
        self.coalescer = coalescer
        self.limiter = limiter
        self.queue = queue
        self.job_repository = job_repository
        self.redis = redis if redis is not None else getattr(coalescer, "redis", None)
        if self.redis is None:
            raise ValueError("redis connection is required")
        self._clock = clock or (lambda: datetime.now(UTC))
        self._sleep = sleep or asyncio.sleep
        self._fresh_rate_limit = (
            fresh_rate_limit if fresh_rate_limit is not None else settings.rate_fresh_scans_per_hour
        )

    async def prepare(self, repo: RepoRef, ip_hash: str) -> ScanIntakeResult:
        cached = await self._find_completed(repo)
        if cached is not None:
            return self._result("cached", cached)

        active = await self.job_repository.find_active(repo.owner, repo.name, repo.sha)
        if active is not None:
            return self._result("coalesced", active)

        job_id = uuid4()
        lock = lock_key(repo.owner, repo.name, repo.sha)
        acquired = await self.coalescer.acquire(
            repo.owner,
            repo.name,
            repo.sha,
            job_id,
            self.settings.scan_lock_ttl_seconds,
        )
        if not acquired:
            return await self._resolve_lock(repo)

        decision = await self.limiter.allow(
            "scan",
            ip_hash,
            self._fresh_rate_limit,
            3600,
        )
        if not decision.allowed:
            await self.coalescer.release(repo.owner, repo.name, repo.sha, job_id)
            raise RateLimitExceeded(decision.retry_after)

        now = self._clock()
        job = ScanJob(
            job_id=job_id,
            repo=repo,
            status=ScanJobStatus.QUEUED,
            offline=self.settings.vibecheck_offline_default,
            attempts=1,
            created_at=now,
            expires_at=now + timedelta(hours=self.settings.artifact_ttl_hours),
        )
        try:
            await self.job_repository.insert(job)
        except ActiveJobConflict:
            await self.coalescer.release(repo.owner, repo.name, repo.sha, job_id)
            return await self._resolve_lock(repo)

        failure_kind = "PUBLISH_FAILED"
        try:
            await self._publish_preflight(job)
            failure_kind = "ENQUEUE_FAILED"
            request = ExecutionRequest(
                job_id=job.job_id,
                repo=repo,
                offline=job.offline,
                lock_key=lock,
                deadline_seconds=self.settings.scan_deadline_seconds,
            )
            await self.queue.enqueue(ScanQueueMessage(job_id=job.job_id, request=request))
        except Exception as error:
            public_code = (
                "SCAN_PUBLISH_FAILED" if failure_kind == "PUBLISH_FAILED" else "SCAN_ENQUEUE_FAILED"
            )
            public_message = (
                "Scan progress is temporarily unavailable."
                if failure_kind == "PUBLISH_FAILED"
                else "Scan queue is temporarily unavailable."
            )
            try:
                await self.job_repository.mark_failed(
                    job.job_id,
                    failure_kind,
                    public_message,
                    self._clock(),
                )
            finally:
                await self.coalescer.release(repo.owner, repo.name, repo.sha, job_id)
            raise AppError(public_code, public_message, 503) from error
        return self._result("queued", job)

    async def _find_completed(self, repo: RepoRef) -> ScanJob | None:
        finder = getattr(self.artifact_store, "get_completed_job", None)
        if callable(finder):
            job = await finder(repo.owner, repo.name, repo.sha)
            if job is not None:
                return job
        return await self.job_repository.find_completed(repo.owner, repo.name, repo.sha)

    async def _resolve_lock(self, repo: RepoRef) -> ScanIntakeResult:
        for attempt in range(4):
            token = await self.coalescer.get(repo.owner, repo.name, repo.sha)
            if token is not None:
                job = await self.job_repository.get_job(token)
                if job is None:
                    job = await self.job_repository.find_active(repo.owner, repo.name, repo.sha)
                if job is not None:
                    return self._result("coalesced", job)
            else:
                job = await self.job_repository.find_active(repo.owner, repo.name, repo.sha)
                if job is not None:
                    return self._result("coalesced", job)
            if attempt < 3:
                await self._sleep(0.05)
        raise ScanConflictError()

    async def _publish_preflight(self, job: ScanJob) -> None:
        event = JobEvent(
            event=ScanStage.PREFLIGHT,
            data={},
            seq=1,
            ts=job.created_at,
        )
        state = JobState(
            job_id=job.job_id,
            status=job.status,
            seq=1,
            events=[event],
            updated_at=job.created_at,
        )
        ttl_seconds = self.settings.artifact_ttl_hours * 3600
        await self.redis.set(
            f"job:state:{job.job_id}",
            state.model_dump_json(),
            ex=ttl_seconds,
        )
        await self.redis.publish(
            f"sse:job:{job.job_id}",
            event.model_dump_json(),
        )

    @staticmethod
    def _result(disposition: str, job: ScanJob) -> ScanIntakeResult:
        return ScanIntakeResult(
            disposition=disposition,
            job=job,
            result_url=(f"/r/{job.repo.owner}/{job.repo.name}/{job.repo.short_sha}"),
        )
