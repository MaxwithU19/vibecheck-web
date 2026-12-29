from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    field_validator,
    model_validator,
)


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


def _serialize_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


UTCDateTime = Annotated[
    datetime,
    AfterValidator(_to_utc),
    PlainSerializer(_serialize_utc, when_used="json"),
]


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ArtifactKind(StrEnum):
    REPORT_HTML = "report.html"
    MAP_HTML = "map.html"
    BRIEF_HTML = "brief.html"
    SCAN_JSON = "scan.json"
    MAP_JSON = "map.json"
    BRIEF_JSON = "brief.json"
    PROMPT_MD = "prompt.md"
    BRIEF_MD = "brief.md"
    MAP_MMD = "map.mmd"


class ScanStage(StrEnum):
    PREFLIGHT = "preflight"
    CLONING = "cloning"
    SCANNING = "scanning"
    MAPPING = "mapping"
    BRIEFING = "briefing"
    SAVING = "saving"
    COMPLETE = "complete"
    FAILED = "failed"


class ScanJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"
    EXPIRED = "expired"


class ReadinessVerdict(StrEnum):
    READY = "ready"
    FIX_BEFORE_LAUNCH = "fix_before_launch"
    DO_NOT_DEPLOY = "do_not_deploy"
    UNKNOWN = "unknown"


class RepoRef(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    owner: str = Field(pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
    name: str = Field(pattern=r"^[A-Za-z0-9._-]{1,100}$")
    repo_id: int = Field(gt=0)
    default_branch: str = Field(min_length=1, max_length=255)
    sha: str = Field(pattern=r"^[0-9a-f]{40}$")

    @field_validator("name")
    @classmethod
    def reject_dot_repository(cls, value: str) -> str:
        if value in {".", ".."}:
            raise ValueError("repository name may not be a dot segment")
        return value

    @field_validator("default_branch")
    @classmethod
    def reject_unsafe_branch(cls, value: str) -> str:
        if ".." in value or any(ord(char) < 32 for char in value):
            raise ValueError("unsafe default branch")
        return value

    @property
    def short_sha(self) -> str:
        return self.sha[:7]

    @property
    def canonical_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.name}"


class SeverityCounts(ContractModel):
    fix_now: int = Field(ge=0)
    fix_soon: int = Field(ge=0)
    minor: int = Field(ge=0)


class LensScores(ContractModel):
    reliability: int = Field(ge=0, le=100)
    boundaries: int = Field(ge=0, le=100)
    architecture: int = Field(ge=0, le=100)
    ops: int = Field(ge=0, le=100)


_READINESS_LABELS = {
    ReadinessVerdict.READY: "READY TO SHIP",
    ReadinessVerdict.FIX_BEFORE_LAUNCH: "FIX BEFORE LAUNCH",
    ReadinessVerdict.DO_NOT_DEPLOY: "DO NOT DEPLOY — CRITICAL LEAKS",
    ReadinessVerdict.UNKNOWN: "UNKNOWN",
}


class RepoSummary(ContractModel):
    owner: str
    repo: str
    sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    short_sha: str = Field(pattern=r"^[0-9a-f]{7}$")
    schema_versions: dict[Literal["scan", "map", "brief"], str]
    generated_at: UTCDateTime
    verdict: ReadinessVerdict
    readiness_label: str
    finding_count: int = Field(ge=0)
    severity_counts: SeverityCounts
    lens_scores: LensScores
    artifact_kinds: list[ArtifactKind]
    incomplete: bool
    warnings: list[str]

    @model_validator(mode="after")
    def validate_frozen_fields(self) -> RepoSummary:
        expected_versions = {"scan": "2.0", "map": "2.1", "brief": "2.2"}
        if self.schema_versions != expected_versions:
            raise ValueError("schema_versions must be exactly scan 2.0, map 2.1, brief 2.2")
        if self.readiness_label != _READINESS_LABELS[self.verdict]:
            raise ValueError("readiness_label does not match verdict")
        if self.short_sha != self.sha[:7]:
            raise ValueError("short_sha must match sha")
        return self


class ScanJob(ContractModel):
    job_id: UUID
    repo: RepoRef
    status: ScanJobStatus
    offline: bool
    attempts: int = Field(ge=1)
    created_at: UTCDateTime
    started_at: UTCDateTime | None = None
    finished_at: UTCDateTime | None = None
    heartbeat_at: UTCDateTime | None = None
    expires_at: UTCDateTime
    error_code: str | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=500)


class ExecutionRequest(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    repo: RepoRef
    offline: bool
    lock_key: str
    deadline_seconds: int = Field(default=60, ge=1, le=120)


class ExecutionResult(ContractModel):
    job_id: UUID
    status: Literal[ScanJobStatus.COMPLETE, ScanJobStatus.FAILED]
    repo: RepoRef
    artifacts: dict[ArtifactKind, bytes] = Field(default_factory=dict)
    summary: RepoSummary | None = None
    duration_ms: int = Field(ge=0)
    error_code: str | None = None
    error_message: str | None = None

    @model_validator(mode="after")
    def validate_terminal_shape(self) -> ExecutionResult:
        if self.status == ScanJobStatus.FAILED:
            if self.artifacts or self.summary is not None:
                raise ValueError("failed execution cannot contain artifacts or a summary")
            if not self.error_code or not self.error_message:
                raise ValueError("failed execution requires a fixed error")
        else:
            if set(self.artifacts) != set(ArtifactKind) or self.summary is None:
                raise ValueError("complete execution requires all nine artifacts and a summary")
        return self


class ScanBundle(ContractModel):
    schema_version: Literal["1.0"] = "1.0"
    job_id: UUID
    repo: RepoRef
    artifacts: dict[ArtifactKind, bytes]
    summary: RepoSummary

    @model_validator(mode="after")
    def validate_complete_bundle(self) -> ScanBundle:
        if set(self.artifacts) != set(ArtifactKind):
            raise ValueError("a bundle must contain exactly all nine artifact kinds")
        return self


class ArtifactPayload(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: ArtifactKind
    body: bytes
    media_type: str
    etag: str
    job_id: UUID
    expires_at: UTCDateTime


class JobEvent(ContractModel):
    event: ScanStage
    data: dict[str, Any]
    seq: int = Field(ge=1)
    ts: UTCDateTime


class JobState(ContractModel):
    job_id: UUID
    status: ScanJobStatus
    seq: int = Field(ge=0)
    events: list[JobEvent] = Field(max_length=64)
    updated_at: UTCDateTime


class ScanQueueMessage(ContractModel):
    job_id: UUID
    request: ExecutionRequest


class ScanIntakeResult(ContractModel):
    disposition: Literal["cached", "coalesced", "queued"]
    job: ScanJob
    result_url: str


class McpTextContent(ContractModel):
    type: Literal["text"] = "text"
    text: str


class McpToolResult(ContractModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    content: list[McpTextContent]
    structured_content: dict[str, Any] | None = Field(default=None, alias="structuredContent")
    is_error: bool = Field(default=False, alias="isError")

    @model_validator(mode="after")
    def validate_single_canonical_result(self) -> McpToolResult:
        if len(self.content) != 1:
            raise ValueError("an MCP tool result must contain exactly one text block")
        if self.structured_content is None:
            raise ValueError("structuredContent is required")
        canonical = json.dumps(
            self.structured_content,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if self.content[0].text != canonical:
            raise ValueError("MCP text content must equal canonical structuredContent")
        return self
