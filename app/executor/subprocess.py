from __future__ import annotations

import asyncio
import json
import logging
import os
import resource
import shutil
import signal
import stat
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config import Settings
from app.executor.base import ProgressCallback, ScanExecutionError
from app.models import (
    ArtifactKind,
    ExecutionRequest,
    ExecutionResult,
    LensScores,
    ReadinessVerdict,
    RepoRef,
    RepoSummary,
    ScanJobStatus,
    ScanStage,
    SeverityCounts,
)

logger = logging.getLogger("vibecheck.web.executor")

_OUTPUT_LIMIT = 256 * 1024
_SIZE_POLL_SECONDS = 0.25
_ARTIFACT_FILES: dict[ArtifactKind, str] = {
    ArtifactKind.REPORT_HTML: "report.html",
    ArtifactKind.MAP_HTML: "map.html",
    ArtifactKind.BRIEF_HTML: "brief.html",
    ArtifactKind.SCAN_JSON: "scan.json",
    ArtifactKind.MAP_JSON: "map.json",
    ArtifactKind.BRIEF_JSON: "brief.json",
    ArtifactKind.PROMPT_MD: "prompt.md",
    ArtifactKind.BRIEF_MD: "brief.md",
    ArtifactKind.MAP_MMD: "map.mmd",
}
_FAILURE_MESSAGES = {
    "INVALID_ARTIFACT": "Scan produced an invalid artifact.",
    "SCHEMA_VERSION_MISMATCH": "Scan output schema version is not supported.",
    "CLONE_TIMEOUT": "Repository clone timed out.",
    "CLONE_FAILED": "Repository clone failed.",
    "REPO_SHA_CHANGED": "Repository head changed during scan.",
    "CHECKOUT_TOO_LARGE": "Repository checkout exceeds the size limit.",
    "SCAN_TIMEOUT": "Scan timed out.",
    "OUTPUT_LEAK_GUARD": "Generated output contained a restricted value.",
    "SCAN_FAILED": "Scan command failed.",
    "CANCELLED": "Scan was cancelled.",
}
_GIT_SAFETY_ARGS = (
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
)
# V8 (Node/ESLint) and the Go runtime (Gitleaks) reserve multi-GiB virtual address
# ranges; a 1 GiB RLIMIT_AS aborts them (std::bad_alloc / cannot allocate memory).
# Keep the cap generous enough for all bundled scanners while still bounding runaway
# allocations; real memory is bounded by the container/cgroup limit and wall clock.
_RLIMIT_AS_SAFE_CEILING = 8 * 1024 * 1024 * 1024
_RLIMIT_CAPS: tuple[tuple[int, int], ...] = (
    (resource.RLIMIT_CPU, 60),
    (resource.RLIMIT_AS, _RLIMIT_AS_SAFE_CEILING),
    (resource.RLIMIT_FSIZE, 256 * 1024 * 1024),
    (resource.RLIMIT_NOFILE, 256),
    (resource.RLIMIT_CORE, 0),
    # Go runtimes (Gitleaks) and Node worker threads need headroom; 64 caused
    # "fatal error: newosproc" inside the multi-process worker container.
    (resource.RLIMIT_NPROC, 512),
)


def _apply_child_limits() -> None:
    for limit_name, cap in _RLIMIT_CAPS:
        soft, hard = resource.getrlimit(limit_name)
        new_soft = cap if soft == resource.RLIM_INFINITY else min(soft, cap)
        new_hard = cap if hard == resource.RLIM_INFINITY else min(hard, cap)
        if new_soft > new_hard:
            new_soft = new_hard
        resource.setrlimit(limit_name, (new_soft, new_hard))


@dataclass(frozen=True, slots=True)
class _CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    failure_code: str | None


def _directory_size(path: Path) -> int:
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except FileNotFoundError:
            continue
        for entry in entries:
            try:
                details = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            total += details.st_size
            if stat.S_ISDIR(details.st_mode):
                stack.append(Path(entry.path))
    return total


def _read_output_file(path: Path, max_bytes: int) -> bytes:
    try:
        before = os.lstat(path)
    except OSError as error:
        raise ScanExecutionError(
            "INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"]
        ) from error
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
    if before.st_size <= 0 or before.st_size > max_bytes:
        raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ScanExecutionError(
            "INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"]
        ) from error
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or opened.st_size != before.st_size
        ):
            raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
        chunks: list[bytes] = []
        remaining = opened.st_size
        while remaining > 0:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
            opened.st_mtime_ns,
        ):
            raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _schema_payload(data: bytes, expected: str) -> dict[str, Any]:
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ScanExecutionError(
            "INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"]
        ) from error
    if not isinstance(payload, dict):
        raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
    version = payload.get("schema_version", payload.get("schemaVersion"))
    if version != expected:
        raise ScanExecutionError(
            "SCHEMA_VERSION_MISMATCH", _FAILURE_MESSAGES["SCHEMA_VERSION_MISMATCH"]
        )
    return payload


def _safe_int(value: object, default: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    value = max(0, value)
    return min(value, maximum) if maximum is not None else value


def _verdict_from_scan(scan: dict[str, Any]) -> ReadinessVerdict:
    readiness = scan.get("readiness")
    raw = ""
    if isinstance(readiness, dict):
        raw = str(readiness.get("state") or readiness.get("label") or "")
    if not raw:
        raw = str(scan.get("verdict") or "")
    text = raw.strip().lower()
    if text.startswith("ready"):
        return ReadinessVerdict.READY
    if text.startswith("fix before launch"):
        return ReadinessVerdict.FIX_BEFORE_LAUNCH
    if text.startswith("do not deploy"):
        return ReadinessVerdict.DO_NOT_DEPLOY
    return ReadinessVerdict.UNKNOWN


def _lens_scores_from_map(map_payload: dict[str, Any] | None) -> dict[str, Any]:
    cards = (map_payload or {}).get("lens_scorecards")
    if not isinstance(cards, list):
        return {}
    scores: dict[str, Any] = {}
    for card in cards:
        if isinstance(card, dict) and isinstance(card.get("lens"), str):
            scores[card["lens"]] = card.get("score")
    return scores


def _summary_from_scan(
    repo: RepoRef,
    scan: dict[str, Any],
    map_payload: dict[str, Any] | None = None,
) -> RepoSummary:
    verdict = _verdict_from_scan(scan)
    labels = {
        ReadinessVerdict.READY: "READY TO SHIP",
        ReadinessVerdict.FIX_BEFORE_LAUNCH: "FIX BEFORE LAUNCH",
        ReadinessVerdict.DO_NOT_DEPLOY: "DO NOT DEPLOY — CRITICAL LEAKS",
        ReadinessVerdict.UNKNOWN: "UNKNOWN",
    }

    findings = scan.get("findings")
    findings_list = findings if isinstance(findings, list) else []
    summary_data = scan.get("summary")
    summary_data = summary_data if isinstance(summary_data, dict) else {}
    severity_data = scan.get("severity_counts")
    if not isinstance(severity_data, dict) or not severity_data:
        severity_data = summary_data
    scores = _lens_scores_from_map(map_payload)
    if not scores:
        raw_scores = scan.get("lens_scores")
        scores = raw_scores if isinstance(raw_scores, dict) else {}
    warnings = scan.get("warnings")
    warning_list = (
        [str(item)[:500] for item in warnings[:100] if item is not None]
        if isinstance(warnings, list)
        else []
    )
    total = summary_data.get("total")
    incomplete = bool(summary_data.get("incomplete", scan.get("incomplete", False)))

    return RepoSummary(
        owner=repo.owner,
        repo=repo.name,
        sha=repo.sha,
        short_sha=repo.short_sha,
        schema_versions={"scan": "2.0", "map": "2.1", "brief": "2.2"},
        generated_at=datetime.now(UTC),
        verdict=verdict,
        readiness_label=labels[verdict],
        finding_count=_safe_int(
            total if total is not None else scan.get("finding_count"),
            len(findings_list),
        ),
        severity_counts=SeverityCounts(
            fix_now=_safe_int(severity_data.get("fix_now")),
            fix_soon=_safe_int(severity_data.get("fix_soon")),
            minor=_safe_int(severity_data.get("minor")),
        ),
        lens_scores=LensScores(
            reliability=_safe_int(scores.get("reliability"), 0, 100),
            boundaries=_safe_int(scores.get("boundaries"), 0, 100),
            architecture=_safe_int(scores.get("architecture"), 0, 100),
            ops=_safe_int(scores.get("ops"), 0, 100),
        ),
        artifact_kinds=list(ArtifactKind),
        incomplete=incomplete,
        warnings=warning_list,
    )


class SubprocessScanExecutor:
    def __init__(
        self,
        settings: Settings,
        vibecheck_bin: str | None = None,
        *,
        git_bin: str = "git",
        clone_timeout_seconds: float | None = None,
        deadline_seconds: float | None = None,
    ) -> None:
        self.settings = settings
        self.vibecheck_bin = vibecheck_bin or settings.vibecheck_bin
        self.git_bin = git_bin
        self.clone_timeout_seconds = (
            clone_timeout_seconds
            if clone_timeout_seconds is not None
            else settings.clone_timeout_seconds
        )
        self.deadline_seconds = (
            deadline_seconds if deadline_seconds is not None else settings.scan_deadline_seconds
        )

    async def execute_scan(
        self,
        req: ExecutionRequest,
        progress_cb: ProgressCallback,
    ) -> ExecutionResult:
        started = time.monotonic()
        try:
            artifacts, summary = await self._execute(req, progress_cb)
        except ScanExecutionError as error:
            return self._failure(req, started, error.code)
        except asyncio.CancelledError:
            raise
        except Exception:
            return self._failure(req, started, "SCAN_FAILED")
        return ExecutionResult(
            job_id=req.job_id,
            status=ScanJobStatus.COMPLETE,
            repo=req.repo,
            artifacts=artifacts,
            summary=summary,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        )

    async def _execute(
        self,
        req: ExecutionRequest,
        progress_cb: ProgressCallback,
    ) -> tuple[dict[ArtifactKind, bytes], RepoSummary]:
        root = Path(tempfile.mkdtemp(prefix="vibecheck-scan-"))
        repo_dir = root / "repo"
        out_dir = root / "out"
        home_dir = root / "home"
        try:
            os.chmod(root, 0o700)
            repo_dir.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            home_dir.mkdir(mode=0o700)
            for directory in (repo_dir, out_dir, home_dir):
                os.chmod(directory, 0o700)
            env = self._child_environment(home_dir, out_dir, req.offline)
            loop = asyncio.get_running_loop()
            deadline_at = loop.time() + min(
                float(req.deadline_seconds), float(self.deadline_seconds)
            )
            max_worktree_bytes = self.settings.max_worktree_kb * 1024

            await progress_cb(ScanStage.CLONING, {})
            clone_timeout = min(float(self.clone_timeout_seconds), deadline_at - loop.time())
            if clone_timeout <= 0:
                raise ScanExecutionError("CLONE_TIMEOUT", _FAILURE_MESSAGES["CLONE_TIMEOUT"])
            clone_argv = [
                self.git_bin,
                *_GIT_SAFETY_ARGS,
                "clone",
                "--depth",
                "1",
                "--single-branch",
                "--no-tags",
                f"https://github.com/{req.repo.owner}/{req.repo.name}.git",
                str(repo_dir),
            ]
            clone = await self._run_command(
                clone_argv,
                env,
                home_dir,
                timeout_seconds=clone_timeout,
                timeout_code="CLONE_TIMEOUT",
                worktree_root=repo_dir,
                max_worktree_bytes=max_worktree_bytes,
            )
            if clone.failure_code is not None:
                raise ScanExecutionError(clone.failure_code, _FAILURE_MESSAGES[clone.failure_code])
            if clone.returncode != 0:
                raise ScanExecutionError("CLONE_FAILED", _FAILURE_MESSAGES["CLONE_FAILED"])

            remaining = deadline_at - loop.time()
            if remaining <= 0:
                raise ScanExecutionError("CLONE_TIMEOUT", _FAILURE_MESSAGES["CLONE_TIMEOUT"])
            rev_parse = await self._run_command(
                [self.git_bin, "-C", str(repo_dir), "rev-parse", "HEAD"],
                env,
                home_dir,
                timeout_seconds=remaining,
                timeout_code="CLONE_TIMEOUT",
                worktree_root=repo_dir,
                max_worktree_bytes=max_worktree_bytes,
            )
            if rev_parse.failure_code is not None:
                raise ScanExecutionError(
                    rev_parse.failure_code, _FAILURE_MESSAGES[rev_parse.failure_code]
                )
            if rev_parse.returncode != 0:
                raise ScanExecutionError("CLONE_FAILED", _FAILURE_MESSAGES["CLONE_FAILED"])
            observed_sha = rev_parse.stdout.decode("utf-8", errors="replace").strip()
            if observed_sha != req.repo.sha:
                raise ScanExecutionError("REPO_SHA_CHANGED", _FAILURE_MESSAGES["REPO_SHA_CHANGED"])

            commands: tuple[tuple[ScanStage, list[str]], ...] = (
                (
                    ScanStage.SCANNING,
                    self._vibecheck_argv(
                        "scan",
                        repo_dir,
                        out_dir,
                        req.offline,
                        [
                            "--fail-on",
                            "none",
                            "--lens",
                            "all",
                            "--json",
                            str(out_dir / "scan.json"),
                            "--out",
                            str(out_dir / "report.html"),
                            "--prompt-bundle",
                            str(out_dir / "prompt.md"),
                            "--no-cache",
                        ],
                    ),
                ),
                (
                    ScanStage.MAPPING,
                    self._vibecheck_argv(
                        "map",
                        repo_dir,
                        out_dir,
                        req.offline,
                        [
                            "--json",
                            str(out_dir / "map.json"),
                            "--out",
                            str(out_dir / "map.html"),
                            "--mermaid",
                            str(out_dir / "map.mmd"),
                            "--detail",
                            "clustered",
                            "--no-cache",
                        ],
                    ),
                ),
                (
                    ScanStage.BRIEFING,
                    self._vibecheck_argv(
                        "brief",
                        repo_dir,
                        out_dir,
                        req.offline,
                        [
                            "--mode",
                            "overview",
                            "--json",
                            str(out_dir / "brief.json"),
                            "--out",
                            str(out_dir / "brief.html"),
                            "--markdown",
                            str(out_dir / "brief.md"),
                            "--max-questions",
                            "12",
                            "--no-cache",
                        ],
                    ),
                ),
            )

            async def _run_stage(
                stage: ScanStage,
                argv: list[str],
                *,
                emit_progress: bool,
            ) -> None:
                remaining = deadline_at - loop.time()
                if remaining <= 0:
                    raise ScanExecutionError("SCAN_TIMEOUT", _FAILURE_MESSAGES["SCAN_TIMEOUT"])
                if emit_progress:
                    await progress_cb(stage, {"artifact": stage.value})
                command = await self._run_command(
                    argv,
                    env,
                    home_dir,
                    timeout_seconds=remaining,
                    timeout_code="SCAN_TIMEOUT",
                    worktree_root=repo_dir,
                    max_worktree_bytes=max_worktree_bytes,
                )
                if command.failure_code is not None:
                    raise ScanExecutionError(
                        command.failure_code, _FAILURE_MESSAGES[command.failure_code]
                    )
                if command.returncode != 0:
                    tail = command.stderr.decode("utf-8", errors="replace")[-600:]
                    logger.warning(
                        "scan command failed: stage=%s returncode=%s stderr_tail=%s",
                        stage.value,
                        command.returncode,
                        tail,
                    )
                    raise ScanExecutionError("SCAN_FAILED", _FAILURE_MESSAGES["SCAN_FAILED"])

            # The scan pass feeds the report; map and brief re-read the repository and
            # are independent of each other, so run them concurrently to stay inside the
            # 60-second wall-clock budget on larger repositories.
            scan_stage, scan_argv = commands[0]
            await _run_stage(scan_stage, scan_argv, emit_progress=True)
            follow_up = commands[1:]
            for stage, _argv in follow_up:
                await progress_cb(stage, {"artifact": stage.value})
            if follow_up:
                tasks = [
                    asyncio.create_task(_run_stage(stage, argv, emit_progress=False))
                    for stage, argv in follow_up
                ]
                try:
                    await asyncio.gather(*tasks)
                except BaseException:
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise

            if out_dir.is_symlink() or not out_dir.is_dir():
                raise ScanExecutionError("INVALID_ARTIFACT", _FAILURE_MESSAGES["INVALID_ARTIFACT"])
            artifacts = {
                kind: _read_output_file(out_dir / filename, self.settings.max_artifact_bytes)
                for kind, filename in _ARTIFACT_FILES.items()
            }
            self._guard_output_secrets(artifacts)
            scan_payload = _schema_payload(artifacts[ArtifactKind.SCAN_JSON], "2.0")
            map_payload = _schema_payload(artifacts[ArtifactKind.MAP_JSON], "2.1")
            _schema_payload(artifacts[ArtifactKind.BRIEF_JSON], "2.2")
            summary = _summary_from_scan(req.repo, scan_payload, map_payload)
            await progress_cb(ScanStage.SAVING, {})
            return artifacts, summary
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def _failure(
        self,
        req: ExecutionRequest,
        started: float,
        code: str,
    ) -> ExecutionResult:
        return ExecutionResult(
            job_id=req.job_id,
            status=ScanJobStatus.FAILED,
            repo=req.repo,
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            error_code=code,
            error_message=_FAILURE_MESSAGES.get(code, _FAILURE_MESSAGES["SCAN_FAILED"]),
        )

    def _child_environment(
        self,
        home_dir: Path,
        out_dir: Path,
        offline: bool,
    ) -> dict[str, str]:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(home_dir),
            "TMPDIR": str(out_dir),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/bin/false",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if offline:
            env["VIBECHECK_OFFLINE"] = "1"
        return env

    def _vibecheck_argv(
        self,
        command: str,
        repo_dir: Path,
        _out_dir: Path,
        offline: bool,
        fixed_args: list[str],
    ) -> list[str]:
        argv = [self.vibecheck_bin, command, str(repo_dir)]
        if offline:
            argv.append("--offline")
        argv.extend(fixed_args)
        return argv

    def _guard_output_secrets(self, artifacts: dict[ArtifactKind, bytes]) -> None:
        secrets = [secret.encode("utf-8") for secret in self.settings.secret_values if secret]
        if any(secret in body for body in artifacts.values() for secret in secrets):
            raise ScanExecutionError("OUTPUT_LEAK_GUARD", _FAILURE_MESSAGES["OUTPUT_LEAK_GUARD"])

    async def _run_command(
        self,
        argv: list[str],
        env: dict[str, str],
        cwd: Path,
        *,
        timeout_seconds: float,
        timeout_code: str,
        worktree_root: Path,
        max_worktree_bytes: int,
    ) -> _CommandResult:
        process = await asyncio.create_subprocess_exec(
            *argv,
            env=env,
            cwd=str(cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_apply_child_limits,
        )
        overflow = asyncio.Event()
        stdout_task = asyncio.create_task(self._read_limited(process.stdout, overflow))
        stderr_task = asyncio.create_task(self._read_limited(process.stderr, overflow))
        readers = (stdout_task, stderr_task)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        failure_code: str | None = None

        try:
            while process.returncode is None:
                if overflow.is_set():
                    failure_code = "INVALID_ARTIFACT"
                    break
                if worktree_root.exists() and _directory_size(worktree_root) > max_worktree_bytes:
                    failure_code = "CHECKOUT_TOO_LARGE"
                    break
                remaining = deadline - loop.time()
                if remaining <= 0:
                    failure_code = timeout_code
                    break
                await asyncio.sleep(min(_SIZE_POLL_SECONDS, 0.05, remaining))
            if (
                failure_code is None
                and worktree_root.exists()
                and _directory_size(worktree_root) > max_worktree_bytes
            ):
                failure_code = "CHECKOUT_TOO_LARGE"

            if failure_code is not None:
                await self._kill_process_group(process)
                await process.wait()
                self._close_process_transports(process)
                await self._cancel_readers(readers)
                stdout, stderr = b"", b""
            else:
                await process.wait()
                await self._kill_process_group(process)
                drain_timeout = max(0.0, deadline - loop.time())
                try:
                    stdout, stderr = await asyncio.wait_for(
                        asyncio.gather(*readers),
                        timeout=drain_timeout,
                    )
                except TimeoutError:
                    failure_code = timeout_code
                    self._close_process_transports(process)
                    await self._cancel_readers(readers)
                    stdout, stderr = b"", b""
            if failure_code is None and overflow.is_set():
                failure_code = "INVALID_ARTIFACT"
        except asyncio.CancelledError:
            await self._kill_process_group(process)
            self._close_process_transports(process)
            await self._cancel_readers(readers)
            raise
        finally:
            await self._kill_process_group(process)
            self._close_process_transports(process)
            await self._cancel_readers(readers)

        return _CommandResult(
            returncode=process.returncode if process.returncode is not None else -1,
            stdout=stdout,
            stderr=stderr,
            failure_code=failure_code,
        )

    @staticmethod
    async def _read_limited(
        stream: asyncio.StreamReader | None,
        overflow: asyncio.Event,
    ) -> bytes:
        if stream is None:
            return b""
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await stream.read(8192)
            if not chunk:
                break
            if total + len(chunk) > _OUTPUT_LIMIT:
                keep = max(0, _OUTPUT_LIMIT - total)
                if keep:
                    chunks.append(chunk[:keep])
                overflow.set()
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    @staticmethod
    async def _kill_process_group(process: asyncio.subprocess.Process) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        if process.returncode is None:
            try:
                await asyncio.wait_for(process.wait(), timeout=2.0)
            except TimeoutError:
                pass

    @staticmethod
    def _close_process_transports(process: asyncio.subprocess.Process) -> None:
        for stream in (process.stdout, process.stderr):
            transport = getattr(stream, "_transport", None)
            if transport is not None:
                transport.close()
        transport = getattr(process, "_transport", None)
        if transport is not None:
            transport.close()

    @staticmethod
    async def _cancel_readers(readers: tuple[asyncio.Task[bytes], ...]) -> None:
        for reader in readers:
            if not reader.done():
                reader.cancel()
        await asyncio.gather(*readers, return_exceptions=True)
