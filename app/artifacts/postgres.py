from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.artifacts.base import ArtifactError, PurgeResult
from app.artifacts.codec import MEDIA_TYPES, CompressedArtifact, decompress_artifact, prepare_bundle
from app.config import Settings
from app.db import RepoLatestRow, ScanArtifactRow, ScanJobRow
from app.models import (
    ArtifactKind,
    ArtifactPayload,
    RepoRef,
    RepoSummary,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
)


def job_repo_from_row(row: ScanJobRow) -> RepoRef:
    return RepoRef(
        owner=row.owner,
        name=row.repo,
        repo_id=row.repo_id,
        default_branch=row.default_branch,
        sha=row.sha.strip(),
    )


class PostgresArtifactStore:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self.settings = settings
        self._clock = clock or (lambda: datetime.now(UTC))

    async def put_bundle(self, job: ScanJob, bundle: ScanBundle) -> None:
        prepared = prepare_bundle(job, bundle, self.settings)
        now = self._clock()
        updated_at = job.finished_at or now
        summary = bundle.summary.model_dump(mode="json")

        async with self._session_factory() as session:
            async with session.begin():
                job_result = await session.execute(
                    update(ScanJobRow)
                    .where(ScanJobRow.job_id == job.job_id)
                    .values(
                        status=ScanJobStatus.COMPLETE.value,
                        summary=summary,
                        finished_at=updated_at,
                        error_code=None,
                        error_message=None,
                    )
                )
                if job_result.rowcount == 0:
                    raise ArtifactError("Scan job does not exist.")

                for kind in ArtifactKind:
                    compressed = prepared[kind]
                    statement = pg_insert(ScanArtifactRow).values(
                        job_id=job.job_id,
                        kind=kind.value,
                        body_gzip=compressed.body_gzip,
                        media_type=MEDIA_TYPES[kind],
                        byte_size=compressed.byte_size,
                        gzip_size=compressed.gzip_size,
                        sha256=compressed.sha256,
                        created_at=updated_at,
                        expires_at=job.expires_at,
                    )
                    statement = statement.on_conflict_do_update(
                        index_elements=[ScanArtifactRow.job_id, ScanArtifactRow.kind],
                        set_={
                            "body_gzip": statement.excluded.body_gzip,
                            "media_type": statement.excluded.media_type,
                            "byte_size": statement.excluded.byte_size,
                            "gzip_size": statement.excluded.gzip_size,
                            "sha256": statement.excluded.sha256,
                            "created_at": statement.excluded.created_at,
                            "expires_at": statement.excluded.expires_at,
                        },
                    )
                    await session.execute(statement)

                latest = pg_insert(RepoLatestRow).values(
                    owner=job.repo.owner,
                    repo=job.repo.name,
                    job_id=job.job_id,
                    sha=job.repo.sha,
                    summary=summary,
                    updated_at=updated_at,
                    expires_at=job.expires_at,
                )
                latest = latest.on_conflict_do_update(
                    index_elements=[RepoLatestRow.owner, RepoLatestRow.repo],
                    set_={
                        "job_id": latest.excluded.job_id,
                        "sha": latest.excluded.sha,
                        "summary": latest.excluded.summary,
                        "updated_at": latest.excluded.updated_at,
                        "expires_at": latest.excluded.expires_at,
                    },
                    where=latest.excluded.updated_at > RepoLatestRow.updated_at,
                )
                await session.execute(latest)

    async def get_artifact(
        self,
        owner: str,
        repo: str,
        sha: str,
        kind: ArtifactKind,
    ) -> ArtifactPayload | None:
        now = self._clock()
        statement = (
            select(ScanArtifactRow, ScanJobRow)
            .join(ScanJobRow, ScanJobRow.job_id == ScanArtifactRow.job_id)
            .where(
                ScanJobRow.owner == owner,
                ScanJobRow.repo == repo,
                ScanJobRow.sha == sha,
                ScanJobRow.status == ScanJobStatus.COMPLETE.value,
                ScanJobRow.expires_at > now,
                ScanArtifactRow.kind == kind.value,
                ScanArtifactRow.expires_at > now,
            )
            .order_by(ScanJobRow.created_at.desc(), ScanJobRow.job_id.desc())
            .limit(1)
        )
        async with self._session_factory() as session:
            result = await session.execute(statement)
            found = result.first()
        if found is None:
            return None
        artifact_row, job_row = found
        compressed = CompressedArtifact(
            body_gzip=bytes(artifact_row.body_gzip),
            byte_size=artifact_row.byte_size,
            gzip_size=artifact_row.gzip_size,
            sha256=artifact_row.sha256,
        )
        body = decompress_artifact(
            compressed,
            max_bytes=self.settings.max_artifact_bytes,
        )
        return ArtifactPayload(
            kind=kind,
            body=body,
            media_type=MEDIA_TYPES[kind],
            etag=compressed.sha256,
            job_id=job_row.job_id,
            expires_at=job_row.expires_at,
        )

    async def get_completed_job(self, owner: str, repo: str, sha: str) -> ScanJob | None:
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
            .order_by(ScanJobRow.finished_at.desc(), ScanJobRow.created_at.desc())
            .limit(1)
        )
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        if row is None:
            return None
        return ScanJob(
            job_id=row.job_id,
            repo=job_repo_from_row(row),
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

    async def get_latest_summary(self, owner: str, repo: str) -> RepoSummary | None:
        now = self._clock()
        statement = select(RepoLatestRow).where(
            RepoLatestRow.owner == owner,
            RepoLatestRow.repo == repo,
            RepoLatestRow.expires_at > now,
        )
        async with self._session_factory() as session:
            result = await session.execute(statement)
            row = result.scalar_one_or_none()
        if row is None:
            return None
        return RepoSummary.model_validate(row.summary)

    async def get_summary(
        self,
        owner: str,
        repo: str,
        short_sha: str,
    ) -> RepoSummary | None:
        now = self._clock()
        statement = (
            select(ScanJobRow)
            .where(
                ScanJobRow.owner == owner,
                ScanJobRow.repo == repo,
                ScanJobRow.sha.startswith(short_sha),
                ScanJobRow.status == ScanJobStatus.COMPLETE.value,
                ScanJobRow.expires_at > now,
                ScanJobRow.summary.is_not(None),
            )
            .order_by(
                ScanJobRow.finished_at.desc(),
                ScanJobRow.created_at.desc(),
                ScanJobRow.job_id.desc(),
            )
            .limit(1)
        )
        async with self._session_factory() as session:
            row = (await session.execute(statement)).scalar_one_or_none()
        if row is None or row.summary is None:
            return None
        return RepoSummary.model_validate(row.summary)

    async def purge_expired(self, now: datetime) -> PurgeResult:
        expired_ids = select(ScanJobRow.job_id).where(ScanJobRow.expires_at < now)
        async with self._session_factory() as session:
            async with session.begin():
                artifacts_result = await session.execute(
                    delete(ScanArtifactRow).where(ScanArtifactRow.job_id.in_(expired_ids))
                )
                latest_result = await session.execute(
                    delete(RepoLatestRow).where(RepoLatestRow.job_id.in_(expired_ids))
                )
                jobs_result = await session.execute(
                    delete(ScanJobRow).where(ScanJobRow.expires_at < now)
                )
        return PurgeResult(
            jobs_deleted=max(0, jobs_result.rowcount or 0),
            artifacts_deleted=max(0, artifacts_result.rowcount or 0),
            latest_deleted=max(0, latest_result.rowcount or 0),
        )
