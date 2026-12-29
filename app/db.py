from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.config import Settings


class Base(DeclarativeBase):
    pass


class ScanJobRow(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        CheckConstraint(
            r"owner ~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'",
            name="scan_jobs_owner_check",
        ),
        CheckConstraint(
            r"repo ~ '^[A-Za-z0-9._-]{1,100}$'",
            name="scan_jobs_repo_check",
        ),
        CheckConstraint("repo_id > 0", name="scan_jobs_repo_id_check"),
        CheckConstraint(
            "char_length(default_branch) BETWEEN 1 AND 255",
            name="scan_jobs_default_branch_len_check",
        ),
        CheckConstraint(
            r"sha ~ '^[0-9a-f]{40}$'",
            name="scan_jobs_sha_check",
        ),
        CheckConstraint(
            "status IN ('queued','running','complete','failed','expired')",
            name="scan_jobs_status_check",
        ),
        CheckConstraint("attempts >= 1", name="scan_jobs_attempts_check"),
        CheckConstraint(
            "error_code IS NULL OR char_length(error_code) <= 64",
            name="scan_jobs_error_code_len_check",
        ),
        CheckConstraint(
            "error_message IS NULL OR char_length(error_message) <= 500",
            name="scan_jobs_error_message_len_check",
        ),
        Index("scan_jobs_repo_sha_created_idx", "owner", "repo", "sha", "created_at"),
        Index(
            "scan_jobs_status_heartbeat_idx",
            "status",
            "heartbeat_at",
            postgresql_where=text("status = 'running'"),
        ),
        Index("scan_jobs_expires_at_idx", "expires_at"),
        Index(
            "scan_jobs_one_active_sha_uidx",
            "owner",
            "repo",
            "sha",
            unique=True,
            postgresql_where=text("status IN ('queued','running')"),
        ),
    )

    job_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    owner: Mapped[str] = mapped_column(Text, nullable=False)
    repo: Mapped[str] = mapped_column(Text, nullable=False)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    default_branch: Mapped[str] = mapped_column(Text, nullable=False)
    sha: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    offline: Mapped[bool] = mapped_column(Boolean, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    error_code: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScanArtifactRow(Base):
    __tablename__ = "scan_artifacts"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('report.html','map.html','brief.html','scan.json','map.json',"
            "'brief.json','prompt.md','brief.md','map.mmd')",
            name="scan_artifacts_kind_check",
        ),
        CheckConstraint(
            "byte_size BETWEEN 1 AND 8388608",
            name="scan_artifacts_byte_size_check",
        ),
        CheckConstraint(
            "gzip_size BETWEEN 1 AND 8388608",
            name="scan_artifacts_gzip_size_check",
        ),
        CheckConstraint(
            r"sha256 ~ '^[0-9a-f]{64}$'",
            name="scan_artifacts_sha256_check",
        ),
        Index("scan_artifacts_expires_at_idx", "expires_at"),
    )

    job_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("scan_jobs.job_id", ondelete="CASCADE"),
        primary_key=True,
    )
    kind: Mapped[str] = mapped_column(Text, primary_key=True)
    body_gzip: Mapped[bytes] = mapped_column(nullable=False)
    media_type: Mapped[str] = mapped_column(Text, nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    gzip_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class RepoLatestRow(Base):
    __tablename__ = "repo_latest"
    __table_args__ = (
        CheckConstraint(r"sha ~ '^[0-9a-f]{40}$'", name="repo_latest_sha_check"),
        Index("repo_latest_sha_idx", "sha"),
        Index("repo_latest_expires_at_idx", "expires_at"),
    )

    owner: Mapped[str] = mapped_column(Text, primary_key=True)
    repo: Mapped[str] = mapped_column(Text, primary_key=True)
    job_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("scan_jobs.job_id", ondelete="CASCADE"),
        nullable=False,
    )
    sha: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


def create_engine(settings: Settings) -> AsyncEngine:
    return create_async_engine(settings.database_url, pool_pre_ping=True)


def create_session_factory(
    engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def encode_summary_json(summary_json: str) -> dict[str, Any]:
    return json.loads(summary_json)


def utcnow() -> datetime:
    return datetime.now(UTC)
