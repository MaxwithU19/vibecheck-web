from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from app.config import Settings
from app.executor.subprocess import SubprocessScanExecutor
from app.models import ExecutionRequest, RepoRef, ScanJobStatus, ScanStage

SHA = "a" * 40

SCRIPT = """#!{python}
import json, os, pathlib, sys, time
OBS = pathlib.Path({obs!r})
MODE = {mode!r}
CANARY = {canary!r}
args = sys.argv[1:]
kind = "git" if pathlib.Path(sys.argv[0]).name.endswith("fake-git") else "vibe"
with (OBS / "calls.jsonl").open("a", encoding="utf-8") as fp:
    fp.write(json.dumps({{"kind": kind, "args": args, "env": dict(os.environ)}}) + "\\n")
if kind == "git":
    if "clone" in args:
        dest = pathlib.Path(args[-1])
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "README.md").write_text("hi", encoding="utf-8")
        if MODE == "cancel":
            (OBS / "child.pid").write_text(str(os.getpid()), encoding="utf-8")
            time.sleep(30)
    else:
        print({head!r})
    raise SystemExit(0)
if MODE == "stderr":
    sys.stderr.write("scanner error " + CANARY)
    sys.stderr.flush()
command = args[0]
json_path = pathlib.Path(args[args.index("--json") + 1])
out_path = pathlib.Path(args[args.index("--out") + 1])
schema = {{"scan": "2.0", "map": "2.1", "brief": "2.2"}}[command]
json_path.write_text(json.dumps({{"schema_version": schema, "verdict": "ready"}}), encoding="utf-8")
if command == "scan":
    pathlib.Path(args[args.index("--prompt-bundle") + 1]).write_text("prompt", encoding="utf-8")
elif command == "map":
    pathlib.Path(args[args.index("--mermaid") + 1]).write_text("flowchart TD", encoding="utf-8")
else:
    pathlib.Path(args[args.index("--markdown") + 1]).write_text("brief", encoding="utf-8")
if MODE == "symlink" and command == "scan":
    outside = pathlib.Path({outside!r})
    outside.write_text("outside", encoding="utf-8")
    out_path.symlink_to(outside)
elif MODE == "leak" and command == "scan":
    out_path.write_text("found " + CANARY, encoding="utf-8")
else:
    out_path.write_text("<html>" + command + "</html>", encoding="utf-8")
"""


def _make_executor(
    tmp_path: Path,
    settings: Settings,
    *,
    mode: str = "ok",
    canary: str = "SECRET_CANARY_VALUE",
) -> tuple[SubprocessScanExecutor, Path, Path]:
    obs = tmp_path / "observed"
    obs.mkdir()
    outside = tmp_path / "outside.txt"
    source = SCRIPT.format(
        python=sys.executable,
        obs=str(obs),
        mode=mode,
        canary=canary,
        head=SHA,
        outside=str(outside),
    )
    git_bin = tmp_path / "fake-git"
    vibe_bin = tmp_path / "fake-vibecheck"
    for path in (git_bin, vibe_bin):
        path.write_text(source, encoding="utf-8")
        path.chmod(0o755)
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))
    return executor, obs, outside


def _request() -> ExecutionRequest:
    repo = RepoRef(
        owner="owner",
        name="repo",
        repo_id=1,
        default_branch="main",
        sha=SHA,
    )
    return ExecutionRequest(
        job_id=uuid4(),
        repo=repo,
        offline=True,
        lock_key=f"lock:scan:{repo.owner}:{repo.name}:{repo.sha}",
        deadline_seconds=60,
    )


async def _noop(_stage: ScanStage, _data: dict[str, object]) -> None:
    return None


async def test_child_env_excludes_parent_secrets(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://parent:db-canary@host/db")
    monkeypatch.setenv("REDIS_URL", "redis://:redis-canary@host/0")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_env_canary")
    configured = settings.model_copy(update={"github_token": "ghp_child_canary"})
    executor, obs, _outside = _make_executor(tmp_path, configured)

    result = await executor.execute_scan(_request(), _noop)

    assert result.status == ScanJobStatus.COMPLETE
    calls = [
        json.loads(line) for line in (obs / "calls.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    child_environments = [entry["env"] for entry in calls]
    for env in child_environments:
        for key in ("DATABASE_URL", "REDIS_URL", "GITHUB_TOKEN", "HTTP_PROXY", "HTTPS_PROXY"):
            assert key not in env
        serialized = json.dumps(env)
        for canary in ("db-canary", "redis-canary", "ghp_env_canary", "ghp_child_canary"):
            assert canary not in serialized


async def test_symlinked_output_is_rejected(settings: Settings, tmp_path: Path) -> None:
    executor, _obs, outside = _make_executor(tmp_path, settings, mode="symlink")

    result = await executor.execute_scan(_request(), _noop)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "INVALID_ARTIFACT"
    assert outside.exists()
    assert "outside" not in (result.error_message or "")


async def test_secret_in_generated_artifact_is_rejected(settings: Settings, tmp_path: Path) -> None:
    canary = "github_pat_secret_output_canary"
    configured = settings.model_copy(update={"github_token": canary})
    executor, _obs, _outside = _make_executor(tmp_path, configured, mode="leak", canary=canary)

    result = await executor.execute_scan(_request(), _noop)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "OUTPUT_LEAK_GUARD"
    assert canary not in result.model_dump_json()
    assert result.artifacts == {}


async def test_scanner_stderr_canary_never_enters_failure_result(
    settings: Settings, tmp_path: Path
) -> None:
    canary = "stderr_canary_5e91"
    executor, _obs, _outside = _make_executor(tmp_path, settings, mode="stderr", canary=canary)

    result = await executor.execute_scan(_request(), _noop)

    assert result.status == ScanJobStatus.COMPLETE
    assert canary not in result.model_dump_json()


async def test_cancellation_kills_group_and_removes_temp(
    settings: Settings, tmp_path: Path
) -> None:
    executor, obs, _outside = _make_executor(
        tmp_path,
        settings.model_copy(update={"max_worktree_kb": 262_144}),
        mode="cancel",
    )
    task = asyncio.create_task(executor.execute_scan(_request(), _noop))
    for _ in range(100):
        if (obs / "child.pid").exists():
            break
        await asyncio.sleep(0.02)
    assert (obs / "child.pid").exists()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    clone_call = json.loads((obs / "calls.jsonl").read_text(encoding="utf-8").splitlines()[0])
    root = Path(clone_call["args"][-1]).parent
    assert not root.exists()
    pid = int((obs / "child.pid").read_text(encoding="utf-8"))
    for _ in range(20):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        await asyncio.sleep(0.05)
    else:
        pytest.fail("child process survived cancellation")
