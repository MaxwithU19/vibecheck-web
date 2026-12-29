from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.models import (
    ArtifactKind,
    ExecutionResult,
    JobEvent,
    JobState,
    LensScores,
    McpTextContent,
    McpToolResult,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanBundle,
    ScanJob,
    ScanJobStatus,
    ScanStage,
    SeverityCounts,
)


def _repo() -> RepoRef:
    return RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=1,
        default_branch="main",
        sha="a" * 40,
    )


def _summary() -> RepoSummary:
    return RepoSummary(
        owner="octocat",
        repo="Hello-World",
        sha="a" * 40,
        short_sha="a" * 7,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=datetime(2026, 12, 29, 12, 0, tzinfo=UTC),
        verdict=ReadinessVerdict.READY,
        readiness_label="READY TO SHIP",
        finding_count=0,
        severity_counts=SeverityCounts(fix_now=0, fix_soon=0, minor=0),
        lens_scores=LensScores(reliability=100, boundaries=100, architecture=100, ops=100),
        artifact_kinds=list(ArtifactKind),
        incomplete=False,
        warnings=[],
    )


def test_enum_values_are_frozen() -> None:
    assert [item.value for item in ArtifactKind] == [
        "report.html",
        "map.html",
        "brief.html",
        "scan.json",
        "map.json",
        "brief.json",
        "prompt.md",
        "brief.md",
        "map.mmd",
    ]
    assert [item.value for item in ScanStage] == [
        "preflight",
        "cloning",
        "scanning",
        "mapping",
        "briefing",
        "saving",
        "complete",
        "failed",
    ]


def test_repo_ref_rejects_uppercase_sha() -> None:
    with pytest.raises(ValidationError):
        RepoRef(
            owner="octocat",
            name="hello-world",
            repo_id=1,
            default_branch="main",
            sha="A" * 40,
        )


@pytest.mark.parametrize("branch", ["main..evil", "main\nother"])
def test_repo_ref_rejects_unsafe_branch(branch: str) -> None:
    with pytest.raises(ValidationError):
        RepoRef(
            owner="octocat",
            name="hello-world",
            repo_id=1,
            default_branch=branch,
            sha="a" * 40,
        )


def test_repo_ref_properties() -> None:
    repo = _repo()
    assert repo.short_sha == "aaaaaaa"
    assert repo.canonical_url == "https://github.com/octocat/Hello-World"


def test_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        SeverityCounts(fix_now=0, fix_soon=0, minor=0, unknown=1)


def test_datetimes_serialize_as_utc_z() -> None:
    event = JobEvent(
        event=ScanStage.PREFLIGHT,
        data={},
        seq=1,
        ts=datetime(2026, 12, 29, 12, 0, tzinfo=UTC),
    )
    payload = json.loads(event.model_dump_json())
    assert payload["ts"] == "2026-12-29T12:00:00Z"


def test_naive_datetimes_are_rejected() -> None:
    with pytest.raises(ValidationError):
        JobEvent(
            event=ScanStage.PREFLIGHT,
            data={},
            seq=1,
            ts=datetime(2026, 12, 29, 12, 0),
        )


def test_summary_schema_versions_and_readiness_label_are_exact() -> None:
    summary = _summary()
    assert summary.schema_versions == {"scan": "2.0", "map": "2.1", "brief": "2.2"}
    dumped = summary.model_dump()

    for field, bad_value in (
        ("schema_versions", {"scan": "9.9"}),
        ("readiness_label", "ship it"),
    ):
        with pytest.raises(ValidationError):
            RepoSummary.model_validate({**dumped, field: bad_value})


def test_bundle_requires_exactly_nine_artifacts() -> None:
    repo = _repo()
    job_id = uuid4()
    artifacts = {kind: b"x" for kind in ArtifactKind}
    bundle = ScanBundle(job_id=job_id, repo=repo, artifacts=artifacts, summary=_summary())
    assert set(bundle.artifacts) == set(ArtifactKind)

    artifacts.pop(ArtifactKind.MAP_MMD)
    with pytest.raises(ValidationError):
        ScanBundle(job_id=job_id, repo=repo, artifacts=artifacts, summary=_summary())


def test_scan_job_and_job_state_round_trip() -> None:
    created = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    job = ScanJob(
        job_id=uuid4(),
        repo=_repo(),
        status=ScanJobStatus.QUEUED,
        offline=True,
        attempts=1,
        created_at=created,
        expires_at=created.replace(day=30),
    )
    event = JobEvent(event=ScanStage.PREFLIGHT, data={}, seq=1, ts=created)
    state = JobState(
        job_id=job.job_id,
        status=job.status,
        seq=1,
        events=[event],
        updated_at=created,
    )
    assert ScanJob.model_validate_json(job.model_dump_json()) == job
    assert JobState.model_validate_json(state.model_dump_json()) == state


def test_failed_execution_result_cannot_carry_artifacts_or_summary() -> None:
    repo = _repo()
    result = ExecutionResult(
        job_id=uuid4(),
        status=ScanJobStatus.FAILED,
        repo=repo,
        duration_ms=1,
        error_code="SCAN_FAILED",
        error_message="Scan failed.",
    )
    assert result.artifacts == {}

    with pytest.raises(ValidationError):
        ExecutionResult(
            job_id=uuid4(),
            status=ScanJobStatus.FAILED,
            repo=repo,
            artifacts={ArtifactKind.SCAN_JSON: b"{}"},
            duration_ms=1,
            error_code="SCAN_FAILED",
            error_message="Scan failed.",
        )


def test_mcp_result_uses_aliases_and_matches_text() -> None:
    payload = {"ok": True}
    result = McpToolResult(
        content=[McpTextContent(text=json.dumps(payload, separators=(",", ":")))],
        structured_content=payload,
    )
    dumped = result.model_dump(by_alias=True)
    assert dumped["structuredContent"] == payload
    assert dumped["isError"] is False

    with pytest.raises(ValidationError):
        McpToolResult(
            content=[McpTextContent(text='{"ok":false}')],
            structured_content={"ok": True},
        )
