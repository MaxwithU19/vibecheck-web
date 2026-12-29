from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _compose() -> dict[str, Any]:
    document = yaml.safe_load((PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def test_compose_defines_local_stack() -> None:
    document = _compose()
    services = document["services"]
    assert {"web", "worker", "postgres", "redis", "migrate"} <= set(services)
    assert "version" not in document
    assert services["web"]["ports"] == ["8000:8000"]
    assert services["web"]["command"] == ["web"]
    assert services["worker"]["command"] == ["worker"]
    assert services["migrate"]["command"] == ["migrate"]


def test_compose_healthchecks_and_dependencies() -> None:
    services = _compose()["services"]
    assert "healthcheck" in services["postgres"]
    assert "healthcheck" in services["redis"]
    assert "healthcheck" in services["web"]
    for name in ("web", "worker"):
        depends_on = services[name]["depends_on"]
        assert depends_on["postgres"]["condition"] == "service_healthy"
        assert depends_on["redis"]["condition"] == "service_healthy"
        assert depends_on["migrate"]["condition"] == "service_completed_successfully"


def test_compose_environment_uses_named_services() -> None:
    services = _compose()["services"]
    environment = services["web"]["environment"]
    assert environment["DATABASE_URL"].endswith("@postgres:5432/vibecheck")
    assert environment["REDIS_URL"] == "redis://redis:6379/0"
    assert environment["PRIMARY_ORIGIN"] == "http://localhost:8000"
    assert environment["TRUSTED_PROXY_HOPS"] == "0"
    assert services["worker"]["environment"]["WORKER_CONCURRENCY"] == "2"


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI is unavailable")
def test_docker_compose_config_is_valid() -> None:
    result = subprocess.run(
        ["docker", "compose", "config", "--quiet"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0 and "unknown command" in result.stderr.lower():
        pytest.skip("docker compose plugin is unavailable")
    assert result.returncode == 0, result.stderr
