from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from app.config import Settings
from app.executor.subprocess import _GIT_SAFETY_ARGS, SubprocessScanExecutor


def _run(command: list[str], cwd: Path, *, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def test_git_safety_args_pin_hooks_symlinks_lfs_submodules_and_redirects() -> None:
    args = list(_GIT_SAFETY_ARGS)
    assert args[::2] == ["-c"] * 10
    settings = dict(item.split("=", 1) for item in args[1::2])

    assert settings == {
        "core.hooksPath": "/dev/null",
        "core.fsmonitor": "false",
        "core.symlinks": "false",
        "protocol.file.allow": "never",
        "protocol.ext.allow": "never",
        "submodule.recurse": "false",
        "filter.lfs.smudge": "",
        "filter.lfs.process": "",
        "filter.lfs.required": "false",
        "http.followRedirects": "false",
    }


def test_child_environment_drops_git_injection_variables(
    settings: Settings,
    tmp_path: Path,
) -> None:
    executor = SubprocessScanExecutor(settings, "unused", git_bin="unused")
    home = tmp_path / "home"
    out = tmp_path / "out"
    home.mkdir()
    out.mkdir()

    env = executor._child_environment(home, out, offline=True)

    for variable in (
        "GIT_TEMPLATE_DIR",
        "GIT_CONFIG",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH_COMMAND",
        "LD_PRELOAD",
        "PYTHONPATH",
    ):
        assert variable not in env
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"


def test_real_git_clone_does_not_run_template_hooks_or_checkout_symlinks(
    settings: Settings,
    tmp_path: Path,
) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None

    fixture = tmp_path / "fixture"
    fixture.mkdir()
    _run([git_bin, "init", "-b", "main"], fixture)
    _run([git_bin, "config", "user.name", "Red Team"], fixture)
    _run([git_bin, "config", "user.email", "redteam@example.invalid"], fixture)
    (fixture / "README.md").write_text("fixture\n", encoding="utf-8")
    os.symlink("/etc/passwd", fixture / "passwd-link")
    _run([git_bin, "add", "."], fixture)
    _run([git_bin, "commit", "-m", "malicious fixture"], fixture)

    hook_marker = tmp_path / "hook-ran"
    template = tmp_path / "git-template"
    hooks = template / "hooks"
    hooks.mkdir(parents=True)
    hook = hooks / "post-checkout"
    hook.write_text(
        f"#!/bin/sh\nprintf 'ran' > '{hook_marker}'\n",
        encoding="utf-8",
    )
    hook.chmod(0o755)

    home = tmp_path / "home"
    out = tmp_path / "out"
    dest = tmp_path / "checkout"
    home.mkdir()
    out.mkdir()
    executor = SubprocessScanExecutor(settings, "unused", git_bin="unused")
    env = executor._child_environment(home, out, offline=True)
    env["GIT_TEMPLATE_DIR"] = str(template)

    safety_args = list(_GIT_SAFETY_ARGS)
    protocol_index = safety_args.index("protocol.file.allow=never") - 1
    del safety_args[protocol_index : protocol_index + 2]
    clone = [
        git_bin,
        *safety_args,
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        str(fixture),
        str(dest),
    ]
    _run(clone, tmp_path, env=env)

    assert hook.is_file()
    assert not hook_marker.exists()
    link = dest / "passwd-link"
    assert link.exists()
    assert not link.is_symlink()
    assert link.read_text(encoding="utf-8") == "/etc/passwd"
    assert "root:x:0:0" not in link.read_text(encoding="utf-8")
