# vibecheck-web v1.0 — Independent Final Review

**Review date:** 2026-12-29

**Base commit:** `12c134c3e162242eed76c09e02160830e23e45bc` (`main`)

**Scope:** full repository at HEAD (131 tracked files), Pillars A–E, security invariants, release gate

**Reviewer:** Subagent-3C (independent final reviewer)

## Stage 1 — Specification compliance

| Area | Verdict | Assessment |
| --- | --- | --- |
| Pillar A — URL swap, preflight, coalescing, rate limit, SSE | PASS | Landing page, strict URL intake, GitHub preflight/cache, canonical redirect behavior, fresh-scan rate limiting, Redis/DB coalescing, replayable SSE, and `POST /api/scans` are wired. |
| Pillar B — Viewer and sandboxed artifacts | FAIL | Three tabs, exact `sandbox="allow-scripts"`, artifact-origin handling, CSP/no-cookie headers, and the clipboard bridge are implemented. However, immutable viewer/artifact URLs stop resolving after a newer scan for another commit (`F-01`). |
| Pillar C — Raw outputs, summary JSON, badge | FAIL | Raw Markdown, sanitized Mermaid, badge escaping/ETag/colors, and caching conform. The SHA-addressed summary endpoint only resolves the current `repo_latest` row, so an old commit's summary returns 404 after a re-scan (`F-01`). |
| Pillar D — Streamable HTTP MCP | PASS | Stateless `POST /mcp`, discover/initialize/tools/list/tools/call, four frozen tool schemas, Origin rejection, GET/DELETE 405, notifications 202, 64 KiB cap, per-IP limiting, and 32,000-character truncation are present and exercised. |
| Pillar E — Operations | FAIL | `/healthz`, `/readyz`, Render Key Value `type: keyvalue` with `ipAllowList: []`, Redis Stream worker broker, migrations, cleanup cron, and no persistent Render disk are correct. Structured redacted logging exists but is never configured by any production entrypoint (`F-02`). |
| Security invariants | PASS | No validated SSRF, XSS, sandbox escape, child-secret leak, or `--ai` invocation path was found. Clone arguments, environment allowlist, rlimits, deadlines, output checks, preflight-before-clone, and fixed GitHub origins are enforced as specified. |

**Stage 1 verdict: NOT COMPLIANT.** Findings `F-01` and `F-02` violate the immutable share contract and Pillar E logging contract.

## Stage 2 — Quality, security, and maintainability

### Findings

#### F-01 — Important: Old commit links and summaries disappear after a re-scan

- **Locations:** `app/routes/pages.py:257`, `app/routes/artifacts.py:85`, `app/routes/raw.py:69`
- **Category:** Functional correctness / immutable share contract
- **Confidence:** 100
- **Evidence:** Viewer, artifact, and summary routes all resolve `get_latest_summary(owner, repo)`, then compare only that latest row's short SHA to the request. They never query a summary for the requested commit. A reproduction with two completed bundles (`aaaaaaa` then `bbbbbbb`) returned `404` for all three old-commit endpoints:
  - `/r/octocat/Hello-World/aaaaaaa`
  - `/artifacts/octocat/Hello-World/aaaaaaa/report.html`
  - `/api/r/octocat/Hello-World/aaaaaaa/summary.json`
- **Impact:** Every shareable link for an earlier commit is broken as soon as a newer commit is scanned, contradicting the immutable `owner/repo/sha` public-artifact contract.
- **Fix:** Add exact-SHA summary lookup (persist summary per job or reconstruct from the job's `scan.json`) and use it in viewer, artifact, and summary routes. Add a regression test that stores two commits and verifies both remain readable.

#### F-02 — Important: Structured redacted logging is implemented but not wired

- **Locations:** `app/logging.py:100`, `app/main.py:31`, `app/worker/main.py:20`, `app/cleanup.py:47`
- **Category:** Operations / security observability
- **Confidence:** 100
- **Evidence:** `configure_logging(settings)` has no production caller. Importing `app.main` left `root_handler_count: 0` and `json_handler_present: False`. Uvicorn, Taskiq, and cleanup therefore emit their default non-JSON handlers without the configured secret redaction processor.
- **Impact:** Pillar E's structured redacted logging requirement is not met in any deployed process; future or third-party exception logging can bypass secret redaction.
- **Fix:** Call `configure_logging(settings)` before app/broker construction in web, worker, and cleanup entrypoints, and add an integration assertion that the production root logger uses `JsonFormatter` with configured redaction.

#### F-03 — Important: The checked-in CI release gate cannot pass a clean checkout

- **Locations:** `.github/workflows/ci.yml:26-35`, `pyproject.toml:25-32`
- **Category:** Release engineering / test coverage
- **Confidence:** 99
- **Evidence:** CI installs only `.[dev]`; Playwright is in the separate `e2e` extra while `pytest tests` imports `tests/e2e/conftest.py`, and no Chromium install step exists. The same CI job also runs `ruff format --check`, which currently exits 1 for five tracked files (`app/badge.py`, `app/routes/badge.py`, `app/routes/raw.py`, `tests/mcp/test_tools.py`, `tests/services/test_raw.py`).
- **Impact:** A fresh CI run fails before exercising the full release suite, and the browser audit advertised by the Definition of Done is not reproducible from CI.
- **Fix:** Install the e2e dependency and Playwright Chromium in a test/e2e job (or keep e2e tests outside unit collection), and apply Ruff formatting before re-running the gate.

#### F-04 — Important: Executor descendant-cleanup regression test is wall-clock flaky

- **Location:** `tests/unit/test_subprocess_executor.py:463-482`
- **Category:** Test reliability / CI determinism
- **Confidence:** 95
- **Evidence:** One of three required full-suite runs failed at line 481 (`COMPLETE` expected, `FAILED` returned) in `30.11s`/`35.53s`/`31.26s` runs; the same test passed in isolated repetition. The test gives the entire clone + rev-parse + three script invocations a 0.5-second executor deadline under a 1.0-second outer timeout.
- **Impact:** The required release command is nondeterministically red on loaded runners, reducing trust in the security regression.
- **Fix:** Raise the test deadline while keeping an outer bound that still catches a hang (the original bug was indefinite), or narrow the test to the affected clone command. Add deterministic timing control instead of relying on sub-second process startup.

### Stage 2 summary

- Critical: 0
- Important: 4
- Total: 4

No authentication, rate-limit bypass, SSRF hole, XSS, sandbox escape, secret canary leak, or accidental AI invocation was validated. The findings above are release-blocking correctness, observability, CI, and test-stability defects.

## Live verification evidence

- `git log --oneline | head -30` — 30 commits reviewed; HEAD `12c134c`.
- `git ls-files | wc -l` — 131 tracked files.
- `python3 -m pytest tests -q` — **431 passed, 5 skipped in 30.11s** (`/tmp/vcw-final-pytest-q.log`).
  - A repeated `-q -rs` run produced **430 passed, 1 failed, 5 skipped in 35.53s** at `tests/unit/test_subprocess_executor.py:481` (`/tmp/vcw-final-pytest-skips.log`).
  - Final verbose run: **431 passed, 5 skipped in 31.26s** (`/tmp/vcw-final-pytest-v.log`).
  - The five skips are PostgreSQL integration tests gated on absent `TEST_DATABASE_URL`.
- `python3 -m ruff check .` — **All checks passed** (`/tmp/vcw-final-ruff.log`).
- `python3 -m ruff format --check app tests scripts` — **FAIL: 5 files would be reformatted** (`/tmp/vcw-final-format.log`).
- `python3 scripts/render_validate.py` — **PASS**; independently confirmed `vibecheck-kv` has `type: keyvalue`, `ipAllowList: []`, and no Render disks (`/tmp/vcw-final-render.log`).
- MCP live ASGI smoke — discover, initialize, four-tool list, cached tool call, bad Origin 403, oversized body 413, GET 405: **1 passed** (`/tmp/vcw-final-mcp-smoke.log`).
- `app/main.py` wiring — all six feature routers plus health via `create_app`; no duplicate route definitions observed. `/healthz` and `/readyz` remain registered through `app/factory.py`.
- AI invocation scan — `git grep -n -e 'AI' -e '--ai'` found documentation/test references only; `SubprocessScanExecutor._vibecheck_argv` has fixed arguments and never passes `--ai`.
- Docker spot-check — Docker 29.1.3 / Compose v5.2.0 present; `Dockerfile` runs as `USER vibecheck` (UID 1001) and includes `ruff`, `bandit`, `pip-audit`, `semgrep`, `gitleaks`, `eslint`, and `npm`.

## Round 1 final verdict

**RELEASE READY: no (superseded by Round 2)**

F-01 breaks previously shared immutable scan URLs, F-02 leaves the security logging contract unwired, F-03 makes the checked-in CI gate fail from a clean checkout, and F-04 makes the required test gate intermittently red.

## Round 2 re-review

**Reviewed commits:** `fe591d0`, `170bc3f`, `f3040fa`, `e0f55d4`

**Review date:** 2026-12-29

**HEAD:** `e0f55d4a24eba5417c1b5b01955e53fc4d2e4039`

### Resolution status

- **F-01 — RESOLVED.** Each completed job now persists its `RepoSummary` in `scan_jobs.summary`; migration `0002_scan_job_summary` is reversible. `get_summary(owner, repo, short_sha)` is implemented in both stores and used by viewer, artifact, and summary routes. Regression coverage writes two commits and confirms both viewer, artifact, and summary endpoints remain readable after the newer scan.
- **F-02 — RESOLVED.** `configure_logging(settings)` is now called by the production web factory, worker entrypoint, and cleanup entrypoint before their services emit logs. The new production test verifies that the root logger uses `JsonFormatter` and redacts a configured secret canary.
- **F-03 — RESOLVED.** CI installs the `e2e` extra and Playwright Chromium before running the full test suite. The five formatting violations were corrected; `ruff format --check` now passes across 105 files. CI workflow assertions cover the new steps.
- **F-04 — RESOLVED.** The descendant-cleanup regression test now uses a 10-second executor deadline and 15-second outer bound. A failure to kill the process group still surfaces as a failed scan or timeout, while normal process startup no longer causes a wall-clock flake.

### Round 2 live verification

- `python3 -m pytest tests -q` — **435 passed, 5 skipped in 30.75s** (`/tmp/vcw-round2-pytest-q.log`); the five skips remain the environment-gated PostgreSQL tests.
- `python3 -m ruff check .` — **All checks passed** (`/tmp/vcw-round2-ruff.log`).
- `python3 -m ruff format --check app tests scripts` — **105 files already formatted** (`/tmp/vcw-round2-format.log`).
- `python3 scripts/render_validate.py` — **PASS**, including keyvalue and no-disk invariants (`/tmp/vcw-round2-render.log`).
- MCP ASGI smoke — discover, initialize, tools/list, tools/call, bad Origin 403, oversized body 413, and GET 405: **1 passed** (`/tmp/vcw-round2-mcp-smoke.log`).
- Diff review found no new functional, security, concurrency, or test-coverage regression in the four fix commits.

## Round 2 final verdict

**RELEASE READY: yes**
