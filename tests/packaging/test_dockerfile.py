from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _dockerfile() -> str:
    return (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_dockerfile_is_multi_stage_python311_with_node() -> None:
    text = _dockerfile()
    stages = re.findall(r"^FROM\s+\S+.*?\s+AS\s+(\w+)", text, flags=re.MULTILINE)
    assert len(stages) >= 5
    assert "runtime" in stages
    assert "ARG PYTHON_IMAGE=python:3.11" in text
    assert "ARG NODE_IMAGE=node:" in text


def test_dockerfile_bundles_all_seven_scanners() -> None:
    text = _dockerfile()
    assert "ruff==" in text
    assert "bandit==" in text
    assert "pip-audit==" in text
    assert "semgrep==" in text
    assert "eslint@" in text
    assert "@typescript-eslint/parser@" in text
    assert "npm audit" in text or "npm_audit" in text or "npm-cli.js" in text
    assert "ARG GITLEAKS_VERSION=8.30.1" in text
    assert "gitleaks version" in text or "gitleaks_${GITLEAKS_VERSION}" in text


def test_every_runtime_scanner_is_resolvable_on_scrubbed_path() -> None:
    text = _dockerfile()
    for binary in (
        "vibecheck",
        "ruff",
        "bandit",
        "pip-audit",
        "semgrep",
        "gitleaks",
        "eslint",
        "npm",
    ):
        assert f"/usr/local/bin/{binary}" in text


def test_dockerfile_installs_vibecheck_at_an_immutable_audited_ref() -> None:
    text = _dockerfile()
    assert "ARG VIBECHECK_GIT_REF=51979b3010021637ec6745ed59e4517352a10282" in text
    assert "git+https://github.com/MaxwithU19/vibecheck.git@${VIBECHECK_GIT_REF}" in text
    assert "vibecheck @ git+" in text


def test_dockerfile_runs_as_non_root_uid_1001() -> None:
    text = _dockerfile()
    assert "--uid 1001" in text
    assert "--gid 1001" in text
    assert "USER vibecheck" in text
    assert not re.search(r"^USER\s+(root|0)$", text, flags=re.MULTILINE)


def test_dockerfile_exposes_web_and_worker_entrypoints() -> None:
    text = _dockerfile()
    entrypoint = (PROJECT_ROOT / "scripts" / "entrypoint.sh").read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["/usr/local/bin/vibecheck-entrypoint"]' in text
    assert 'CMD ["web"]' in text
    assert "uvicorn app.main:app" in entrypoint
    assert "taskiq worker app.worker.main:broker" in entrypoint
    assert '"${WORKER_CONCURRENCY:-2}"' in entrypoint


def test_dockerignore_excludes_build_and_cache_artifacts() -> None:
    ignored = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for expected in (
        ".git",
        ".github",
        ".venv",
        "node_modules",
        "**/node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "tests",
        "docs",
    ):
        assert expected in ignored
