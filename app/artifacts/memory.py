from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from app.artifacts.base import PurgeResult
from app.artifacts.codec import (
    MAX_EXPANSION_RATIO,
    MEDIA_TYPES,
    CompressedArtifact,
    decompress_artifact,
    prepare_bundle,
)
from app.config import Settings
from app.models import (
    ArtifactKind,
    ArtifactPayload,
    RepoSummary,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
)


class MemoryArtifactStore:
    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.settings = settings
        self._clock = clock or (lambda: datetime.now(UTC))
        self._jobs: dict[UUID, ScanJob] = {}
        self._artifacts: dict[tuple[UUID, ArtifactKind], CompressedArtifact] = {}
        self._summaries: dict[UUID, RepoSummary] = {}
        self._updated_at: dict[UUID, datetime] = {}

    async def put_bundle(self, job: ScanJob, bundle: ScanBundle) -> None:
        prepared = prepare_bundle(job, bundle, self.settings)
        completed = job.model_copy(
            update={
                "status": ScanJobStatus.COMPLETE,
                "finished_at": job.finished_at or self._clock(),
            }
        )
        self._jobs[completed.job_id] = completed
        self._summaries[completed.job_id] = bundle.summary.model_copy(deep=True)
        self._updated_at[completed.job_id] = completed.finished_at or completed.created_at
        for kind in ArtifactKind:
            self._artifacts[(completed.job_id, kind)] = prepared[kind]

    async def get_artifact(
        self,
        owner: str,
        repo: str,
        sha: str,
        kind: ArtifactKind,
    ) -> ArtifactPayload | None:
        job = self._newest_job(owner, repo, sha=sha)
        if job is None:
            return None
        row = self._artifacts.get((job.job_id, kind))
        if row is None:
            return None
        body = decompress_artifact(
            row,
            max_bytes=self.settings.max_artifact_bytes,
            max_ratio=MAX_EXPANSION_RATIO,
        )
        return ArtifactPayload(
            kind=kind,
            body=bytes(body),
            media_type=MEDIA_TYPES[kind],
            etag=row.sha256,
            job_id=job.job_id,
            expires_at=job.expires_at,
        )

    async def get_latest_summary(self, owner: str, repo: str) -> RepoSummary | None:
        job = self._newest_job(owner, repo)
        if job is None:
            return None
        summary = self._summaries.get(job.job_id)
        return summary.model_copy(deep=True) if summary is not None else None

    async def get_summary(
        self,
        owner: str,
        repo: str,
        short_sha: str,
    ) -> RepoSummary | None:
        job = self._newest_job(owner, repo, short_sha=short_sha)
        if job is None:
            return None
        summary = self._summaries.get(job.job_id)
        return summary.model_copy(deep=True) if summary is not None else None

    async def purge_expired(self, now: datetime) -> PurgeResult:
        expired = [job for job in self._jobs.values() if job.expires_at < now]
        expired_ids = {job.job_id for job in expired}
        latest_before = self._latest_job_ids()
        latest_deleted = sum(job_id in expired_ids for job_id in latest_before)
        artifacts_deleted = sum(job_id in expired_ids for job_id, _kind in self._artifacts)
        for job_id in expired_ids:
            self._jobs.pop(job_id, None)
            self._summaries.pop(job_id, None)
            self._updated_at.pop(job_id, None)
        self._artifacts = {
            key: value for key, value in self._artifacts.items() if key[0] not in expired_ids
        }
        return PurgeResult(
            jobs_deleted=len(expired_ids),
            artifacts_deleted=artifacts_deleted,
            latest_deleted=latest_deleted,
        )

    async def count_artifacts(self, job_id: UUID) -> int:
        return sum(key[0] == job_id for key in self._artifacts)

    async def get_job(self, job_id: UUID) -> ScanJob | None:
        return self._jobs.get(job_id)

    async def get_completed_job(self, owner: str, repo: str, sha: str) -> ScanJob | None:
        return self._newest_job(owner, repo, sha=sha)

    def _newest_job(
        self,
        owner: str,
        repo: str,
        *,
        sha: str | None = None,
        short_sha: str | None = None,
    ) -> ScanJob | None:
        now = self._clock()
        matches = [
            job
            for job in self._jobs.values()
            if job.repo.owner == owner
            and job.repo.name == repo
            and (sha is None or job.repo.sha == sha)
            and (short_sha is None or job.repo.sha.startswith(short_sha))
            and job.status == ScanJobStatus.COMPLETE
            and job.expires_at > now
        ]
        if not matches:
            return None
        return max(
            matches,
            key=lambda job: (
                self._updated_at.get(job.job_id, job.created_at),
                job.created_at,
                str(job.job_id),
            ),
        )

    def _latest_job_ids(self) -> set[UUID]:
        latest: dict[tuple[str, str], tuple[datetime, UUID]] = {}
        for job in self._jobs.values():
            key = (job.repo.owner, job.repo.name)
            rank = (self._updated_at.get(job.job_id, job.created_at), job.job_id)
            if key not in latest or rank > latest[key]:
                latest[key] = rank
        return {job_id for _updated, job_id in latest.values()}
