from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import ScanJobRow
from app.models import RepoRef, ScanJob, ScanJobStatus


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


class SqlAlchemyWorkerJobRepository:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock or (lambda: datetime.now(UTC))

    async def get_job(self, job_id: UUID | str) -> ScanJob | None:
        try:
            parsed = job_id if isinstance(job_id, UUID) else UUID(str(job_id))
        except ValueError:
            return None
        statement = select(ScanJobRow).where(ScanJobRow.job_id == parsed)
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        return _row_to_job(row) if row is not None else None

    async def mark_running(
        self,
        job_id: UUID,
        started_at: datetime,
        heartbeat_at: datetime,
    ) -> ScanJob | None:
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
                        status=ScanJobStatus.RUNNING.value,
                        started_at=started_at,
                        heartbeat_at=heartbeat_at,
                    )
                )
        return await self.get_job(job_id)

    async def mark_heartbeat(self, job_id: UUID, timestamp: datetime) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                await session.execute(
                    update(ScanJobRow)
                    .where(
                        ScanJobRow.job_id == job_id,
                        ScanJobRow.status == ScanJobStatus.RUNNING.value,
                    )
                    .values(heartbeat_at=timestamp)
                )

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
                        heartbeat_at=finished_at,
                    )
                )
