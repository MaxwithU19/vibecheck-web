from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from app.errors import AppError
from app.models import ArtifactKind, ArtifactPayload, RepoSummary, ScanBundle, ScanJob


class ArtifactError(AppError):
    def __init__(
        self,
        message: str,
        code: str = "INVALID_ARTIFACT",
        status_code: int = 400,
    ) -> None:
        super().__init__(code, message, status_code)


class ArtifactLimitError(ArtifactError):
    def __init__(self, message: str) -> None:
        super().__init__(message, code="ARTIFACT_TOO_LARGE", status_code=413)


@dataclass(frozen=True, slots=True)
class PurgeResult:
    jobs_deleted: int
    artifacts_deleted: int
    latest_deleted: int


class ArtifactStore(Protocol):
    async def put_bundle(self, job: ScanJob, bundle: ScanBundle) -> None: ...

    async def get_artifact(
        self,
        owner: str,
        repo: str,
        sha: str,
        kind: ArtifactKind,
    ) -> ArtifactPayload | None: ...

    async def get_latest_summary(self, owner: str, repo: str) -> RepoSummary | None: ...

    async def get_summary(
        self,
        owner: str,
        repo: str,
        short_sha: str,
    ) -> RepoSummary | None: ...

    async def purge_expired(self, now: datetime) -> PurgeResult: ...
