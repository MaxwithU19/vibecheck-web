"""Persist each completed job's summary for immutable SHA lookups.

Revision ID: 0002_scan_job_summary
Revises: 0001_initial
Create Date: 2026-12-29
"""

from __future__ import annotations

from alembic import op

revision = "0002_scan_job_summary"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

UPGRADE_STATEMENTS: tuple[str, ...] = ("ALTER TABLE scan_jobs ADD COLUMN summary jsonb",)

DOWNGRADE_STATEMENTS: tuple[str, ...] = ("ALTER TABLE scan_jobs DROP COLUMN summary",)


def upgrade() -> None:
    for statement in UPGRADE_STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for statement in DOWNGRADE_STATEMENTS:
        op.execute(statement)
