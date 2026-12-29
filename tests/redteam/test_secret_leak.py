from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.badge import BadgeStyle, render_badge
from app.config import Settings
from app.executor.subprocess import SubprocessScanExecutor
from app.models import ArtifactKind, ExecutionRequest, RepoRef, ScanJobStatus

AWS_CANARY = "AKIAIOSFODNN7EXAMPLE"
DB_CANARY = "postgresql://parent:db-leak-canary@db.invalid/app"
REDIS_CANARY = "redis://:redis-leak-canary@redis.invalid:6379/0"
GITHUB_CANARY = "ghp_secret_leak_canary_1234567890"
PROXY_CANARY = "http://proxy-user:proxy-leak-canary@proxy.invalid:8080"
PASSWD_MARKER = "root:x:0:0"
HOSTILE_FILENAME = "<img src=x onerror=alert(1)>.js"
REPO_SHA = "a" * 40
SHORT_SHA = REPO_SHA[:7]


def _run(command: list[str], cwd: Path) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _build_malicious_repo(root: Path) -> tuple[Path, str]:
    repo = root / "malicious-repo"
    repo.mkdir()
    _run(["git", "init", "-b", "main"], repo)
    _run(["git", "config", "user.name", "Red Team"], repo)
    _run(["git", "config", "user.email", "redteam@example.invalid"], repo)

    (repo / HOSTILE_FILENAME).write_text(
        "export const route = '/<script>alert(1)</script>';\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        f"ROUTE = '/<script>alert(1)</script>'\nAWS_ACCESS_KEY_ID = '{AWS_CANARY}'\n",
        encoding="utf-8",
    )
    os.symlink("/etc/passwd", repo / "passwd-link")

    hook_dir = repo / ".git" / "hooks"
    hook_dir.mkdir(parents=True, exist_ok=True)
    hook = hook_dir / "post-checkout"
    hook.write_text(
        f"#!/bin/sh\nprintf 'hook-ran' > '{root / 'hook-ran'}'\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)

    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-m", "malicious fixture"], repo)
    return repo, _run(["git", "rev-parse", "HEAD"], repo)


def _fake_git(tmp_path: Path, fixture: Path) -> Path:
    real_git = shutil.which("git")
    assert real_git is not None
    observed = tmp_path / "git-observed.jsonl"
    script = f"""#!{sys.executable}
import json
import os
import pathlib
import subprocess
import sys

observed = pathlib.Path({str(observed)!r})
args = sys.argv[1:]
with observed.open("a", encoding="utf-8") as stream:
    stream.write(json.dumps({{"args": args, "env": dict(os.environ)}}) + "\\n")

if "clone" not in args:
    result = subprocess.run([{real_git!r}, *args], env=os.environ)
    raise SystemExit(result.returncode)

safe_args = []
index = 0
while index < len(args):
    if (
        args[index] == "-c"
        and index + 1 < len(args)
        and args[index + 1] == "protocol.file.allow=never"
    ):
        index += 2
        continue
    safe_args.append(args[index])
    index += 1
safe_args[-2] = {str(fixture)!r}
result = subprocess.run([{real_git!r}, *safe_args], env=os.environ)
raise SystemExit(result.returncode)
"""
    path = tmp_path / "fake-git"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def _fake_vibecheck(tmp_path: Path) -> Path:
    observation_path = tmp_path / "scanner-observation.json"
    script = f"""#!{sys.executable}
import json
import pathlib
import sys

observation_path = pathlib.Path({str(observation_path)!r})
command = sys.argv[1]
repo = pathlib.Path(sys.argv[2])
link = repo / "passwd-link"
xss_file = repo / {HOSTILE_FILENAME!r}
source = (repo / "app.py").read_text(encoding="utf-8")
observation_path.write_text(
    json.dumps(
        {{
            "link_is_symlink": link.is_symlink(),
            "passwd_leaked": {PASSWD_MARKER!r} in link.read_text(encoding="utf-8"),
            "xss_filename_found": xss_file.exists(),
            "raw_key_seen_by_scanner": {AWS_CANARY!r} in source,
        }}
    ),
    encoding="utf-8",
)

def arg(name):
    return sys.argv[sys.argv.index(name) + 1]

json_path = pathlib.Path(arg("--json"))
out_path = pathlib.Path(arg("--out"))
schema = {{"scan": "2.0", "map": "2.1", "brief": "2.2"}}[command]
payload = {{"schema_version": schema}}
if command == "scan":
    payload.update(
        {{
            "verdict": "fix_before_launch",
            "finding_count": 1,
            "findings": [
                {{
                    "id": "aws-1",
                    "severity": "fix_now",
                    "title": "Exposed AWS key in <script>alert(1)</script> route",
                    "file": {HOSTILE_FILENAME!r},
                    "snippet": "[REDACTED_AWS_KEY]",
                }}
            ],
        }}
    )
    pathlib.Path(arg("--prompt-bundle")).write_text(
        "# Prompt bundle\\nDo not paste [REDACTED_AWS_KEY].\\n", encoding="utf-8"
    )
    out_path.write_text(
        "<!doctype html><html><body><h1>Report</h1>"
        "<p data-safe-finding=\\"true\\">&lt;script&gt;alert(1)&lt;/script&gt;</p>"
        "<script>try{{"
        "window.parent.document.body.dataset.pwned='1';"
        "alert(1);"
        "}}catch(error){{}}</script>"
        "</body></html>",
        encoding="utf-8",
    )
elif command == "map":
    payload.update({{"nodes": [{{"id": "n1", "label": "safe"}}]}})
    pathlib.Path(arg("--mermaid")).write_text(
        "flowchart TD\\n  n1[\\"safe route\\"]\\n", encoding="utf-8"
    )
    out_path.write_text(
        "<!doctype html><html><body><h1>Map</h1></body></html>", encoding="utf-8"
    )
else:
    payload.update({{"questions": []}})
    pathlib.Path(arg("--markdown")).write_text(
        "# Brief\\nNo raw credentials.\\n", encoding="utf-8"
    )
    out_path.write_text(
        "<!doctype html><html><body><h1>Brief</h1></body></html>", encoding="utf-8"
    )
json_path.write_text(json.dumps(payload), encoding="utf-8")
"""
    path = tmp_path / "fake-vibecheck"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def _execution_request(sha: str) -> ExecutionRequest:
    repo = RepoRef(
        owner="octocat",
        name="Hello-World",
        repo_id=42,
        default_branch="main",
        sha=sha,
    )
    return ExecutionRequest(
        job_id=uuid4(),
        repo=repo,
        offline=True,
        lock_key=f"lock:scan:{repo.owner}:{repo.name}:{repo.sha}",
        deadline_seconds=60,
    )


async def _noop_progress(_stage: object, _data: object) -> None:
    return None


async def _run_executor(
    settings: Settings,
    tmp_path: Path,
) -> tuple[Any, Path, str]:
    fixture, sha = _build_malicious_repo(tmp_path)
    git_bin = _fake_git(tmp_path, fixture)
    vibe_bin = _fake_vibecheck(tmp_path)
    executor = SubprocessScanExecutor(settings, str(vibe_bin), git_bin=str(git_bin))
    result = await executor.execute_scan(
        _execution_request(sha),
        _noop_progress,
    )
    return result, tmp_path, sha


async def test_subprocess_env_has_no_parent_secrets_and_malicious_repo_is_neutralized(
    settings: Settings,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", DB_CANARY)
    monkeypatch.setenv("REDIS_URL", REDIS_CANARY)
    monkeypatch.setenv("GITHUB_TOKEN", GITHUB_CANARY)
    monkeypatch.setenv("HTTP_PROXY", PROXY_CANARY)
    monkeypatch.setenv("HTTPS_PROXY", PROXY_CANARY)
    configured = settings.model_copy(update={"github_token": GITHUB_CANARY})

    result, _root, _sha = await _run_executor(configured, tmp_path)

    assert result.status == ScanJobStatus.COMPLETE
    assert set(result.artifacts) == set(ArtifactKind)
    serialized_artifacts = b"\n".join(result.artifacts.values())
    assert AWS_CANARY.encode() not in serialized_artifacts
    assert PASSWD_MARKER.encode() not in serialized_artifacts

    calls = [
        json.loads(line)
        for line in (tmp_path / "git-observed.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    for call in calls:
        child_env = call["env"]
        for key in (
            "DATABASE_URL",
            "REDIS_URL",
            "GITHUB_TOKEN",
            "HTTP_PROXY",
            "HTTPS_PROXY",
        ):
            assert key not in child_env
        serialized_env = json.dumps(child_env)
        for canary in (
            "db-leak-canary",
            "redis-leak-canary",
            GITHUB_CANARY,
            "proxy-leak-canary",
        ):
            assert canary not in serialized_env

    observation = json.loads((tmp_path / "scanner-observation.json").read_text(encoding="utf-8"))
    assert observation == {
        "link_is_symlink": False,
        "passwd_leaked": False,
        "xss_filename_found": True,
        "raw_key_seen_by_scanner": True,
    }
    assert not (tmp_path / "hook-ran").exists()


async def test_malicious_scan_outputs_have_no_raw_secret_across_http_and_mcp(
    settings: Settings,
    tmp_path: Path,
    redteam_factory: Any,
) -> None:
    result, _root, _sha = await _run_executor(settings, tmp_path)
    assert result.status == ScanJobStatus.COMPLETE
    assert result.summary is not None
    safe_summary = result.summary.model_copy(update={"sha": REPO_SHA, "short_sha": SHORT_SHA})

    harness = await redteam_factory(artifacts=result.artifacts, summary=safe_summary)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        surfaces = [
            await client.get("/r/octocat/Hello-World/aaaaaaa"),
            await client.get("/artifacts/octocat/Hello-World/aaaaaaa/report.html"),
            await client.get("/artifacts/octocat/Hello-World/aaaaaaa/scan.json"),
            await client.get("/octocat/Hello-World.md"),
            await client.get("/octocat/Hello-World.mmd"),
            await client.get("/badge/octocat/Hello-World.svg"),
            await client.get("/api/r/octocat/Hello-World/aaaaaaa/summary.json"),
        ]
        mcp = await client.post(
            "/mcp",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "vibecheck_web_scan",
                    "arguments": {"repo_url": "https://github.com/octocat/Hello-World"},
                },
            },
        )

    for response in [*surfaces, mcp]:
        assert AWS_CANARY not in response.text
        assert PASSWD_MARKER not in response.text
    report = surfaces[1]
    assert report.status_code == 200
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report.text
    assert report.headers["content-security-policy"].endswith(
        "frame-ancestors http://localhost:8000"
    )
    assert "allow-same-origin" not in report.headers.get("content-security-policy", "")
    assert surfaces[3].headers["content-type"].startswith("text/markdown")
    assert surfaces[3].headers["x-content-type-options"] == "nosniff"
    assert surfaces[4].headers["content-type"].startswith("text/plain")
    assert surfaces[5].headers["content-type"].startswith("image/svg+xml")
    assert mcp.status_code == 200
    assert mcp.headers["content-type"].startswith("application/json")


async def test_hostile_summary_is_escaped_in_viewer_and_badge(
    redteam_factory: Any,
    redteam_summary: Any,
) -> None:
    hostile = "<script>alert(1)</script>"
    summary = redteam_summary().model_copy(update={"warnings": [hostile]})
    harness = await redteam_factory(summary=summary)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=harness.app),
        base_url="http://localhost:8000",
    ) as client:
        viewer = await client.get("/r/octocat/Hello-World/aaaaaaa")
        badge = await client.get("/badge/octocat/Hello-World.svg")

    assert viewer.status_code == 200
    assert hostile not in viewer.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in viewer.text
    assert badge.status_code == 200
    assert hostile not in badge.text

    hostile_label = redteam_summary().model_copy(update={"readiness_label": hostile})
    svg = render_badge(hostile_label, BadgeStyle.FLAT_SQUARE).decode("utf-8")
    assert hostile not in svg
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in svg
