from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from app.config import Settings
from app.executor.subprocess import SubprocessScanExecutor
from app.models import (
    ArtifactKind,
    ExecutionRequest,
    RepoRef,
    ScanJobStatus,
    ScanStage,
)

SHA = "a" * 40
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)


def make_request(*, offline: bool = True) -> ExecutionRequest:
    repo = RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )
    return ExecutionRequest(
        job_id=uuid4(),
        repo=repo,
        offline=offline,
        lock_key=f"lock:scan:{repo.owner}:{repo.name}:{repo.sha}",
        deadline_seconds=60,
    )


GIT_SCRIPT = """#!{python}
import json, os, pathlib, subprocess, sys, time
OBS = pathlib.Path({obs!r})
OBS.mkdir(parents=True, exist_ok=True)
args = sys.argv[1:]
with (OBS / "git-calls.jsonl").open("a", encoding="utf-8") as fp:
    fp.write(json.dumps({{"args": args, "env": dict(os.environ)}}) + "\\n")
mode = {mode!r}
if "clone" in args:
    dest = pathlib.Path(args[-1])
    root = dest.parent
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "README.md").write_text("hello\\n", encoding="utf-8")
    modes = {{
        "root": oct(os.stat(root).st_mode & 0o777),
        "repo": oct(os.stat(dest).st_mode & 0o777),
        "out": oct(os.stat(root / "out").st_mode & 0o777),
        "home": oct(os.stat(root / "home").st_mode & 0o777),
    }}
    (OBS / "dirs.json").write_text(json.dumps(modes), encoding="utf-8")
    if mode == "oversize":
        (dest / "large.bin").write_bytes(b"x" * 65536)
        time.sleep(1.0)
    if mode == "sleep":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        (OBS / "child.pid").write_text(str(child.pid), encoding="utf-8")
        time.sleep(30)
    if mode in {{"orphan", "escaped_orphan"}}:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            start_new_session=(mode == "escaped_orphan"),
        )
        (OBS / "child.pid").write_text(str(child.pid), encoding="utf-8")
        raise SystemExit(0)
elif "-C" in args and "rev-parse" in args:
    print({head!r})
else:
    raise SystemExit(3)
"""


VIBECHECK_SCRIPT = """#!{python}
import json, os, pathlib, resource, sys, time
OBS = pathlib.Path({obs!r})
OBS.mkdir(parents=True, exist_ok=True)
args = sys.argv[1:]
with (OBS / "vibecheck-calls.jsonl").open("a", encoding="utf-8") as fp:
    fp.write(json.dumps({{"args": args}}) + "\\n")
(OBS / "vibecheck-env.json").write_text(json.dumps(dict(os.environ)), encoding="utf-8")
limits = {{}}
for name in (
    "RLIMIT_CPU", "RLIMIT_AS", "RLIMIT_FSIZE",
    "RLIMIT_NOFILE", "RLIMIT_CORE", "RLIMIT_NPROC",
):
    limits[name] = list(resource.getrlimit(getattr(resource, name)))
(OBS / "rlimits.json").write_text(json.dumps(limits), encoding="utf-8")
mode = {mode!r}
command = args[0]
if mode == "slow":
    time.sleep(30)
if mode == "nonzero" and command == "map":
    raise SystemExit(7)
if mode == "missing" and command == "brief":
    raise SystemExit(0)
json_path = pathlib.Path(args[args.index("--json") + 1])
out_path = pathlib.Path(args[args.index("--out") + 1])
schemas = {{"scan": "2.0", "map": "2.1", "brief": "2.2"}}
schema = schemas[command]
if mode == "schema" and command == "scan":
    schema = "9.9"
payload = {{"schema_version": schema}}
if command == "scan":
    payload.update({{"verdict": "ready", "finding_count": 0, "findings": []}})
    prompt_path = pathlib.Path(args[args.index("--prompt-bundle") + 1])
    prompt_path.write_text("# prompt\\n", encoding="utf-8")
elif command == "map":
    mmd_path = pathlib.Path(args[args.index("--mermaid") + 1])
    mmd_path.write_text("flowchart TD\\n  A --> B\\n", encoding="utf-8")
else:
    markdown_path = pathlib.Path(args[args.index("--markdown") + 1])
    markdown_path.write_text("# brief\\n", encoding="utf-8")
if mode == "bad-json" and command == "scan":
    json_path.write_text("not json", encoding="utf-8")
else:
    json_path.write_text(json.dumps(payload), encoding="utf-8")
if mode == "symlink" and command == "scan":
    outside = pathlib.Path({outside!r})
    outside.write_text("outside", encoding="utf-8")
    out_path.symlink_to(outside)
elif mode == "leak" and command == "scan":
    out_path.write_text({canary!r}, encoding="utf-8")
elif mode == "oversize" and command == "scan":
    out_path.write_bytes(b"x" * 4096)
elif not (mode == "missing" and command == "brief"):
    out_path.write_text("<html>" + command + "</html>", encoding="utf-8")
if mode == "scan-exit-1" and command == "scan":
    if "--fail-on" not in args or args[args.index("--fail-on") + 1] != "none":
        raise SystemExit(1)
"""


def write_scripts(
    tmp_path: Path,
    *,
    git_mode: str = "ok",
    vibe_mode: str = "ok",
    sha: str = SHA,
    canary: str = "secret-canary-never-log",
) -> tuple[Path, Path, Path]:
    obs = tmp_path / "observed"
    obs.mkdir()
    outside = tmp_path / "outside.txt"
    git_bin = tmp_path / "fake-git"
    vibe_bin = tmp_path / "fake-vibecheck"
    git_source = GIT_SCRIPT.format(
        python=sys.executable,
        obs=str(obs),
        mode=git_mode,
        head=sha,
    )
    vibe_source = VIBECHECK_SCRIPT.format(
        python=sys.executable,
        obs=str(obs),
        mode=vibe_mode,
        outside=str(outside),
        canary=canary,
    )
    git_bin.write_text(git_source, encoding="utf-8")
    vibe_bin.write_text(vibe_source, encoding="utf-8")
    git_bin.chmod(0o755)
    vibe_bin.chmod(0o755)
    return git_bin, vibe_bin, obs


def read_jsonl(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


async def test_successful_execution_uses_exact_argv_and_allowlisted_env(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path)
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))
    stages: list[ScanStage] = []

    async def progress(stage: ScanStage, _data: dict[str, object]) -> None:
        stages.append(stage)

    result = await executor.execute_scan(make_request(), progress)

    assert result.status == ScanJobStatus.COMPLETE
    assert set(result.artifacts) == set(ArtifactKind)
    assert result.summary is not None
    assert result.summary.schema_versions == {"scan": "2.0", "map": "2.1", "brief": "2.2"}
    assert result.summary.verdict.value == "ready"
    assert stages == [
        ScanStage.CLONING,
        ScanStage.SCANNING,
        ScanStage.MAPPING,
        ScanStage.BRIEFING,
        ScanStage.SAVING,
    ]

    git_calls = read_jsonl(obs / "git-calls.jsonl")
    clone_args = git_calls[0]["args"]
    assert clone_args[:20] == [
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.symlinks=false",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "submodule.recurse=false",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "filter.lfs.required=false",
        "-c",
        "http.followRedirects=false",
    ]
    assert clone_args[20:27] == [
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "https://github.com/octocat/Hello-World.git",
        clone_args[-1],
    ]
    root = Path(clone_args[-1]).parent
    assert git_calls[1]["args"] == ["-C", str(root / "repo"), "rev-parse", "HEAD"]

    vibe_calls = read_jsonl(obs / "vibecheck-calls.jsonl")
    assert vibe_calls[0]["args"] == [
        "scan",
        str(root / "repo"),
        "--offline",
        "--fail-on",
        "none",
        "--lens",
        "all",
        "--json",
        str(root / "out/scan.json"),
        "--out",
        str(root / "out/report.html"),
        "--prompt-bundle",
        str(root / "out/prompt.md"),
        "--no-cache",
    ]
    assert vibe_calls[1]["args"] == [
        "map",
        str(root / "repo"),
        "--offline",
        "--json",
        str(root / "out/map.json"),
        "--out",
        str(root / "out/map.html"),
        "--mermaid",
        str(root / "out/map.mmd"),
        "--detail",
        "clustered",
        "--no-cache",
    ]
    assert vibe_calls[2]["args"] == [
        "brief",
        str(root / "repo"),
        "--offline",
        "--mode",
        "overview",
        "--json",
        str(root / "out/brief.json"),
        "--out",
        str(root / "out/brief.html"),
        "--markdown",
        str(root / "out/brief.md"),
        "--max-questions",
        "12",
        "--no-cache",
    ]
    for call in vibe_calls:
        assert "--ai" not in call["args"]
        assert "--open" not in call["args"]
        assert "--interactive" not in call["args"]

    observed_env = json.loads((obs / "vibecheck-env.json").read_text(encoding="utf-8"))
    assert observed_env == {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(root / "home"),
        "TMPDIR": str(root / "out"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "VIBECHECK_OFFLINE": "1",
    }
    assert "DATABASE_URL" not in observed_env
    assert "REDIS_URL" not in observed_env
    assert "GITHUB_TOKEN" not in observed_env
    modes = json.loads((obs / "dirs.json").read_text(encoding="utf-8"))
    assert modes == {"root": "0o700", "repo": "0o700", "out": "0o700", "home": "0o700"}
    assert not root.exists()


async def test_child_process_receives_required_rlimits(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path)
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.COMPLETE
    limits = json.loads((obs / "rlimits.json").read_text(encoding="utf-8"))
    assert limits["RLIMIT_CPU"][0] <= 60
    assert limits["RLIMIT_AS"][0] <= 8 * 1024 * 1024 * 1024
    assert limits["RLIMIT_AS"][0] >= 4 * 1024 * 1024 * 1024
    assert limits["RLIMIT_FSIZE"][0] <= 256 * 1024 * 1024
    assert limits["RLIMIT_NOFILE"][0] <= 256
    assert limits["RLIMIT_CORE"] == [0, 0]
    assert limits["RLIMIT_NPROC"][0] <= 512
    assert limits["RLIMIT_NPROC"][0] >= 256


async def test_online_execution_omits_offline_flag_and_env(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path)
    executor = SubprocessScanExecutor(
        settings.model_copy(update={"vibecheck_offline_default": False}),
        str(vibe_bin),
        git_bin=str(git_bin),
    )

    result = await executor.execute_scan(make_request(offline=False), _noop_progress)

    assert result.status == ScanJobStatus.COMPLETE
    assert "--offline" not in read_jsonl(obs / "vibecheck-calls.jsonl")[0]["args"]
    env = json.loads((obs / "vibecheck-env.json").read_text(encoding="utf-8"))
    assert "VIBECHECK_OFFLINE" not in env


async def test_sha_mismatch_fails_before_scanner_invocation(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path, sha="b" * 40)
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "REPO_SHA_CHANGED"
    assert not (obs / "vibecheck-calls.jsonl").exists()


async def test_schema_mismatch_fails_without_artifacts(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, vibe_mode="schema")
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "SCHEMA_VERSION_MISMATCH"
    assert result.artifacts == {}
    assert result.summary is None


async def test_missing_output_fails_as_invalid_artifact(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, vibe_mode="missing")
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "INVALID_ARTIFACT"


async def test_nonzero_scanner_exit_is_a_redacted_failure(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, vibe_mode="nonzero")
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "SCAN_FAILED"
    assert result.error_message == "Scan command failed."


async def test_timeout_kills_process_group_and_removes_temp(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path, git_mode="sleep")
    executor = SubprocessScanExecutor(
        settings,
        str(vibe_bin),
        git_bin=str(git_bin),
        clone_timeout_seconds=0.2,
    )

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "CLONE_TIMEOUT"
    clone_call = read_jsonl(obs / "git-calls.jsonl")[0]
    root = Path(clone_call["args"][-1]).parent
    assert not root.exists()
    child_pid = int((obs / "child.pid").read_text(encoding="utf-8"))
    await _assert_process_gone(child_pid)


async def test_shared_deadline_stops_scanner(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path, vibe_mode="slow")
    executor = SubprocessScanExecutor(
        settings,
        str(vibe_bin),
        git_bin=str(git_bin),
        deadline_seconds=0.3,
    )

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "SCAN_TIMEOUT"
    clone_call = read_jsonl(obs / "git-calls.jsonl")[0]
    assert not Path(clone_call["args"][-1]).parent.exists()


async def test_checkout_size_cap_kills_clone(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, git_mode="oversize")
    executor = SubprocessScanExecutor(
        settings.model_copy(update={"max_worktree_kb": 1}),
        str(vibe_bin),
        git_bin=str(git_bin),
    )

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "CHECKOUT_TOO_LARGE"


async def test_oversized_artifact_is_rejected(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, vibe_mode="oversize")
    executor = SubprocessScanExecutor(
        settings.model_copy(update={"max_artifact_bytes": 1024}),
        str(vibe_bin),
        git_bin=str(git_bin),
    )

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.FAILED
    assert result.error_code == "INVALID_ARTIFACT"


async def test_direct_child_exit_kills_same_group_descendant(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path, git_mode="orphan")
    executor = SubprocessScanExecutor(
        settings,
        str(vibe_bin),
        git_bin=str(git_bin),
        deadline_seconds=10.0,
    )
    try:
        result = await asyncio.wait_for(
            executor.execute_scan(make_request(), _noop_progress),
            timeout=15.0,
        )

        assert result.status == ScanJobStatus.COMPLETE
        child_pid = int((obs / "child.pid").read_text(encoding="utf-8"))
        await _assert_process_gone(child_pid)
    finally:
        _kill_pid_file(obs / "child.pid")


async def test_setsid_descendant_cannot_bypass_deadline(settings: Settings, tmp_path: Path) -> None:
    git_bin, vibe_bin, obs = write_scripts(tmp_path, git_mode="escaped_orphan")
    executor = SubprocessScanExecutor(
        settings,
        str(vibe_bin),
        git_bin=str(git_bin),
        deadline_seconds=0.2,
    )
    try:
        started = time.monotonic()
        result = await asyncio.wait_for(
            executor.execute_scan(make_request(), _noop_progress),
            timeout=1.0,
        )
        elapsed = time.monotonic() - started

        assert result.status == ScanJobStatus.FAILED
        assert result.error_code == "CLONE_TIMEOUT"
        assert elapsed < 1.0
    finally:
        _kill_pid_file(obs / "child.pid")


async def _noop_progress(_stage: ScanStage, _data: dict[str, object]) -> None:
    return None


def _kill_pid_file(path: Path) -> None:
    if not path.exists():
        return
    try:
        pid = int(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass


async def _assert_process_gone(pid: int) -> None:
    for _ in range(20):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        await asyncio.sleep(0.05)
    pytest.fail(f"child process {pid} survived process-group kill")


def test_summary_from_real_scan_and_map_shapes() -> None:
    from app.executor.subprocess import _summary_from_scan
    from app.models import ReadinessVerdict

    repo = RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=SHA,
    )
    scan = {
        "readiness": {"state": "FIX BEFORE LAUNCH", "label": "FIX BEFORE LAUNCH"},
        "summary": {
            "total": 15,
            "fix_now": 0,
            "fix_soon": 0,
            "minor": 15,
            "incomplete": True,
        },
        "findings": [{} for _ in range(15)],
    }
    map_payload = {
        "lens_scorecards": [
            {"lens": "architecture", "score": 100},
            {"lens": "boundaries", "score": 90},
            {"lens": "ops", "score": 80},
            {"lens": "reliability", "score": 70},
        ]
    }

    summary = _summary_from_scan(repo, scan, map_payload)

    assert summary.verdict is ReadinessVerdict.FIX_BEFORE_LAUNCH
    assert summary.readiness_label == "FIX BEFORE LAUNCH"
    assert summary.finding_count == 15
    assert summary.severity_counts.minor == 15
    assert summary.lens_scores.architecture == 100
    assert summary.lens_scores.reliability == 70
    assert summary.incomplete is True


async def test_scan_exit_code_one_means_findings_not_failure(
    settings: Settings, tmp_path: Path
) -> None:
    git_bin, vibe_bin, _obs = write_scripts(tmp_path, vibe_mode="scan-exit-1")
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))

    result = await executor.execute_scan(make_request(), _noop_progress)

    assert result.status == ScanJobStatus.COMPLETE
