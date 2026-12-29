from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_render_yaml() -> dict[str, Any]:
    document = yaml.safe_load((PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _services(document: dict[str, Any]) -> list[dict[str, Any]]:
    services = document["services"]
    assert isinstance(services, list)
    return services


def _service(document: dict[str, Any], name: str) -> dict[str, Any]:
    matches = [service for service in _services(document) if service.get("name") == name]
    assert len(matches) == 1, f"expected exactly one service named {name}"
    return matches[0]


def _env(service: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["key"]: entry for entry in service["envVars"]}


def _semantic_validator():
    path = PROJECT_ROOT / "scripts" / "render_validate.py"
    spec = importlib.util.spec_from_file_location("render_validate", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_render_defines_postgres_and_keyvalue_without_disks() -> None:
    document = _load_render_yaml()
    databases = document.get("databases")
    assert isinstance(databases, list) and databases
    assert databases[0]["name"] == "vibecheck-db"

    keyvalue = _service(document, "vibecheck-kv")
    assert keyvalue["type"] == "keyvalue"
    assert keyvalue["ipAllowList"] == []
    assert not any("disk" in service for service in _services(document))


def test_render_defines_web_worker_and_cron_services() -> None:
    document = _load_render_yaml()
    web = _service(document, "vibecheck-web")
    worker = _service(document, "vibecheck-worker")
    cron = _service(document, "vibecheck-cleanup")

    assert web["type"] == "web"
    assert web["runtime"] == "docker"
    assert web["dockerCommand"] == "/usr/local/bin/vibecheck-entrypoint web"
    assert web["healthCheckPath"] == "/healthz"
    assert "alembic upgrade head" in web["preDeployCommand"]

    assert worker["type"] == "worker"
    assert worker["runtime"] == "docker"
    assert worker["dockerCommand"] == "/usr/local/bin/vibecheck-entrypoint worker"

    assert cron["type"] == "cron"
    assert cron["runtime"] == "docker"
    assert cron["schedule"] == "0 * * * *"
    assert cron["dockerCommand"] == "/usr/local/bin/vibecheck-entrypoint cleanup"


@pytest.mark.parametrize("name", ["vibecheck-web", "vibecheck-worker"])
def test_render_wires_database_and_keyvalue_connections(name: str) -> None:
    document = _load_render_yaml()
    service = _service(document, name)
    env = _env(service)

    database_ref = env["DATABASE_URL"]["fromDatabase"]
    assert database_ref["name"] == "vibecheck-db"
    assert database_ref["property"] == "connectionString"

    redis_ref = env["REDIS_URL"]["fromService"]
    assert redis_ref["type"] == "keyvalue"
    assert redis_ref["name"] == "vibecheck-kv"
    assert redis_ref["property"] == "connectionString"


def test_render_wires_required_environment_variables() -> None:
    document = _load_render_yaml()
    web_env = _env(_service(document, "vibecheck-web"))

    assert web_env["GITHUB_TOKEN"]["sync"] is False
    assert "value" not in web_env["GITHUB_TOKEN"]
    for key in (
        "PRIMARY_ORIGIN",
        "ARTIFACT_ORIGIN",
        "MCP_ALLOWED_ORIGINS",
        "VIBECHECK_OFFLINE_DEFAULT",
        "RATE_FRESH_SCANS_PER_HOUR",
        "ARTIFACT_TTL_HOURS",
        "IP_HASH_SECRET",
    ):
        assert key in web_env
    assert web_env["ARTIFACT_ORIGIN"]["value"] == ""
    assert web_env["VIBECHECK_OFFLINE_DEFAULT"]["value"] == "true"
    assert web_env["RATE_FRESH_SCANS_PER_HOUR"]["value"] == "5"
    assert web_env["ARTIFACT_TTL_HOURS"]["value"] == "24"
    assert web_env["IP_HASH_SECRET"]["generateValue"] is True

    cron_env = _env(_service(document, "vibecheck-cleanup"))
    assert cron_env["ARTIFACT_TTL_HOURS"]["value"] == "24"
    assert cron_env["APP_ENV"]["value"] == "production"


def test_render_semantic_validator_accepts_blueprint() -> None:
    document = _load_render_yaml()
    validator = _semantic_validator()
    assert validator.validate_semantics(document) == []


@pytest.mark.parametrize(
    ("mutate", "expected_fragment"),
    [
        (
            lambda doc: _service(doc, "vibecheck-kv").update({"ipAllowList": ["0.0.0.0/0"]}),
            "ipAllowList",
        ),
        (
            lambda doc: _service(doc, "vibecheck-web").pop("preDeployCommand"),
            "preDeploy",
        ),
        (
            lambda doc: _service(doc, "vibecheck-cleanup").update({"schedule": "*/5 * * * *"}),
            "schedule",
        ),
        (
            lambda doc: _service(doc, "vibecheck-web").update({"disk": {"name": "data"}}),
            "disk",
        ),
    ],
)
def test_render_semantic_validator_rejects_drift(mutate, expected_fragment: str) -> None:
    document = _load_render_yaml()
    mutate(document)
    errors = _semantic_validator().validate_semantics(document)
    assert any(expected_fragment in error for error in errors)
