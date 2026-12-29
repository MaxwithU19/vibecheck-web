from __future__ import annotations

import importlib.util
from pathlib import Path

from sqlalchemy.dialects.postgresql import JSONB

from app.db import Base


def _load_migration(filename: str = "0001_initial.py") -> object:
    path = Path("app/migrations/versions") / filename
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_initial_migration_contains_required_postgres_objects() -> None:
    module = _load_migration()
    sql = "\n".join(module.UPGRADE_STATEMENTS)
    lowered = sql.lower()

    assert {"scan_jobs", "scan_artifacts", "repo_latest"} == set(Base.metadata.tables)
    assert "create table scan_jobs" in lowered
    assert "create table scan_artifacts" in lowered
    assert "create table repo_latest" in lowered
    assert "scan_jobs_one_active_sha_uidx" in lowered
    assert "where status in ('queued','running')" in lowered
    assert "on delete cascade" in lowered
    assert "summary jsonb not null" in lowered
    assert "body_gzip bytea not null" in lowered
    assert "check (byte_size between 1 and 8388608)" in lowered
    assert "down_revision = none" not in lowered


def test_sqlalchemy_metadata_matches_migration_contract() -> None:
    jobs = Base.metadata.tables["scan_jobs"]
    artifacts = Base.metadata.tables["scan_artifacts"]
    latest = Base.metadata.tables["repo_latest"]

    assert set(jobs.primary_key.columns.keys()) == {"job_id"}
    assert set(artifacts.primary_key.columns.keys()) == {"job_id", "kind"}
    assert set(latest.primary_key.columns.keys()) == {"owner", "repo"}

    unique_indexes = {index.name: index for index in jobs.indexes if index.name}
    active = unique_indexes["scan_jobs_one_active_sha_uidx"]
    assert active.unique is True
    where = str(active.dialect_options["postgresql"]["where"])
    assert "status IN" in where
    assert "queued" in where and "running" in where

    artifact_fk = next(iter(artifacts.foreign_keys))
    latest_fk = next(iter(latest.foreign_keys))
    assert artifact_fk.ondelete == "CASCADE"
    assert latest_fk.ondelete == "CASCADE"
    assert isinstance(latest.c.summary.type, JSONB)


def test_scan_job_summary_migration_is_reversible() -> None:
    module = _load_migration("0002_scan_job_summary.py")
    upgrade = "\n".join(module.UPGRADE_STATEMENTS).lower()
    downgrade = "\n".join(module.DOWNGRADE_STATEMENTS).lower()

    assert module.down_revision == "0001_initial"
    assert "alter table scan_jobs add column summary jsonb" in upgrade
    assert "alter table scan_jobs drop column summary" in downgrade


def test_initial_migration_downgrade_drops_all_tables() -> None:
    module = _load_migration()
    sql = "\n".join(module.DOWNGRADE_STATEMENTS).lower()
    assert "drop table repo_latest" in sql
    assert "drop table scan_artifacts" in sql
    assert "drop table scan_jobs" in sql
