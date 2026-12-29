"""Initial v1 schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-29
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

UPGRADE_STATEMENTS: tuple[str, ...] = (
    r"""
CREATE TABLE scan_jobs (
    job_id uuid PRIMARY KEY,
    owner text NOT NULL CHECK (owner ~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'),
    repo text NOT NULL CHECK (repo ~ '^[A-Za-z0-9._-]{1,100}$'),
    repo_id bigint NOT NULL CHECK (repo_id > 0),
    default_branch text NOT NULL CHECK (char_length(default_branch) BETWEEN 1 AND 255),
    sha char(40) NOT NULL CHECK (sha ~ '^[0-9a-f]{40}$'),
    source_url text NOT NULL,
    status text NOT NULL CHECK (status IN ('queued','running','complete','failed','expired')),
    offline boolean NOT NULL,
    attempts integer NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    error_code text CHECK (error_code IS NULL OR char_length(error_code) <= 64),
    error_message text CHECK (error_message IS NULL OR char_length(error_message) <= 500),
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    heartbeat_at timestamptz,
    expires_at timestamptz NOT NULL
)
""",
    """
CREATE INDEX scan_jobs_repo_sha_created_idx
    ON scan_jobs (owner, repo, sha, created_at DESC)
""",
    """
CREATE INDEX scan_jobs_status_heartbeat_idx
    ON scan_jobs (status, heartbeat_at) WHERE status = 'running'
""",
    "CREATE INDEX scan_jobs_expires_at_idx ON scan_jobs (expires_at)",
    """
CREATE UNIQUE INDEX scan_jobs_one_active_sha_uidx
    ON scan_jobs (owner, repo, sha) WHERE status IN ('queued','running')
""",
    """
CREATE TABLE scan_artifacts (
    job_id uuid NOT NULL REFERENCES scan_jobs(job_id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN (
        'report.html','map.html','brief.html','scan.json','map.json',
        'brief.json','prompt.md','brief.md','map.mmd'
    )),
    body_gzip bytea NOT NULL,
    media_type text NOT NULL,
    byte_size bigint NOT NULL CHECK (byte_size BETWEEN 1 AND 8388608),
    gzip_size bigint NOT NULL CHECK (gzip_size BETWEEN 1 AND 8388608),
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (job_id, kind)
)
""",
    "CREATE INDEX scan_artifacts_expires_at_idx ON scan_artifacts (expires_at)",
    """
CREATE TABLE repo_latest (
    owner text NOT NULL,
    repo text NOT NULL,
    job_id uuid NOT NULL REFERENCES scan_jobs(job_id) ON DELETE CASCADE,
    sha char(40) NOT NULL CHECK (sha ~ '^[0-9a-f]{40}$'),
    summary jsonb NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (owner, repo)
)
""",
    "CREATE INDEX repo_latest_sha_idx ON repo_latest (sha)",
    "CREATE INDEX repo_latest_expires_at_idx ON repo_latest (expires_at)",
)

DOWNGRADE_STATEMENTS: tuple[str, ...] = (
    "DROP TABLE repo_latest",
    "DROP TABLE scan_artifacts",
    "DROP TABLE scan_jobs",
)


def upgrade() -> None:
    for statement in UPGRADE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE_STATEMENTS:
        op.execute(statement)
