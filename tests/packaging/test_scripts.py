from __future__ import annotations

import importlib.util
import stat
import subprocess
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _render_validator():
    path = PROJECT_ROOT / "scripts" / "render_validate.py"
    spec = importlib.util.spec_from_file_location("render_validate_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_render_validator_script_has_no_semantic_errors() -> None:
    document = yaml.safe_load((PROJECT_ROOT / "render.yaml").read_text(encoding="utf-8"))
    validator = _render_validator()
    assert validator.validate_semantics(document) == []


def test_render_validator_detects_missing_services() -> None:
    validator = _render_validator()
    errors = validator.validate_semantics({"services": []})
    joined = "\n".join(errors)
    assert "vibecheck-web" in joined
    assert "vibecheck-worker" in joined
    assert "vibecheck-cleanup" in joined
    assert "vibecheck-kv" in joined
    assert "Postgres" in joined


def test_entrypoint_script_is_executable() -> None:
    path = PROJECT_ROOT / "scripts" / "entrypoint.sh"
    assert path.exists()
    assert path.stat().st_mode & stat.S_IXUSR


def _write_stub(directory: Path, name: str, output: Path) -> None:
    stub = directory / name
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f"printf 'command={name}\\nargs=%s\\n' \"$*\" > {output}\n"
        "printf 'primary=%s\\nmcp=%s\\n' \"${PRIMARY_ORIGIN:-}\" "
        '"${MCP_ALLOWED_ORIGINS:-}" >> '
        f"{output}\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)


def test_entrypoint_runs_web_and_derives_render_origin(tmp_path: Path) -> None:
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    output = tmp_path / "output.txt"
    _write_stub(binary_dir, "uvicorn", output)
    env = {
        "PATH": f"{binary_dir}:/usr/bin:/bin",
        "RENDER_EXTERNAL_URL": "https://demo.onrender.com",
        "PORT": "9000",
    }
    subprocess.run(
        ["bash", str(PROJECT_ROOT / "scripts" / "entrypoint.sh"), "web"],
        env=env,
        check=True,
    )
    lines = output.read_text(encoding="utf-8")
    assert "command=uvicorn" in lines
    assert "app.main:app" in lines
    assert "--port 9000" in lines
    assert "primary=https://demo.onrender.com" in lines
    assert "mcp=https://demo.onrender.com" in lines


def test_entrypoint_runs_taskiq_worker(tmp_path: Path) -> None:
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    output = tmp_path / "output.txt"
    _write_stub(binary_dir, "taskiq", output)
    env = {
        "PATH": f"{binary_dir}:/usr/bin:/bin",
        "WORKER_CONCURRENCY": "3",
        "LOG_LEVEL": "INFO",
    }
    subprocess.run(
        ["bash", str(PROJECT_ROOT / "scripts" / "entrypoint.sh"), "worker"],
        env=env,
        check=True,
    )
    lines = output.read_text(encoding="utf-8")
    assert "command=taskiq" in lines
    assert "worker app.worker.main:broker" in lines
    assert "--workers 3" in lines


def test_entrypoint_runs_cleanup_and_migrations(tmp_path: Path) -> None:
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    output = tmp_path / "output.txt"
    _write_stub(binary_dir, "python", output)
    _write_stub(binary_dir, "alembic", output)
    env = {
        "PATH": f"{binary_dir}:/usr/bin:/bin",
        "DATABASE_URL": "postgresql+asyncpg://example",
        "REDIS_URL": "redis://example:6379/0",
    }
    subprocess.run(
        ["bash", str(PROJECT_ROOT / "scripts" / "entrypoint.sh"), "cleanup"],
        env=env,
        check=True,
    )
    assert "-m app.cleanup" in output.read_text(encoding="utf-8")

    subprocess.run(
        ["bash", str(PROJECT_ROOT / "scripts" / "entrypoint.sh"), "migrate"],
        env=env,
        check=True,
    )
    assert "upgrade head" in output.read_text(encoding="utf-8")


def test_ci_workflow_runs_tests_ruff_and_docker_build() -> None:
    workflow_path = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs: Any = workflow["jobs"]
    assert "test" in jobs and "docker" in jobs

    test_steps = "\n".join(str(step.get("run", "")) for step in jobs["test"]["steps"])
    assert ".[dev,e2e]" in test_steps
    assert "playwright install --with-deps chromium" in test_steps
    assert "ruff check ." in test_steps
    assert "ruff format --check app tests scripts" in test_steps
    assert "pytest tests" in test_steps
    assert "render_validate.py" in test_steps
    assert "docker compose config" in test_steps

    build_steps = jobs["docker"]["steps"]
    build = next(step for step in build_steps if "build-push-action" in str(step.get("uses", "")))
    assert build["with"]["context"] == "."
    assert "VIBECHECK_GIT_REF" in build["with"]["build-args"]
