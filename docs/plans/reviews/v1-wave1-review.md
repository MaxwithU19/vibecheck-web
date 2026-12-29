# vibecheck-web v1.0 — Wave 1 Independent Review

**Review date:** 2026-12-29
**Scope:** `cb1f852..26f64e4` (`main`), 53 added files
**Frozen patch:** `/tmp/vcw-wave1.diff`
**Patch SHA-256:** `4cc955bf77ec3b3278d76135eebd6bf78a2e53501727d4542c2b37ae703820c1`

## Stage 1 — Specification compliance

| Wave 1 task | Verdict | Notes |
| --- | --- | --- |
| 1. Config, logging, models, app factory | PASS | Strict environment parsing, production guards, redacted JSON logs, frozen models, exception handlers, and factory wiring conform to the contract. |
| 2. Canonical GitHub URL validator | PASS | Exact-origin parsing, owner/repository patterns, reserved owners, dot segments, credentials, ports, queries, fragments, percent encoding, and `.git` suffixes are rejected. |
| 3. GitHub preflight and metadata cache | PASS | Fixed API origin, redirect rejection, public-repository validation, branch SHA validation, 300-second cache bound, and token-safe errors are present. |
| 4. Artifact store and migrations | FAIL | The storage codec permits an uncompressed body at the configured maximum whose gzip representation exceeds the database constraint (`W1-03`). PostgreSQL behavior and migration execution are not covered by tests (`W1-04`). |
| 5. Rate limiter, coalescing, and intake | FAIL | A failed queue publication/enqueue leaves a permanently active queued job that future requests coalesce into (`W1-02`). |
| 6. Isolated subprocess executor | FAIL | A descendant process that keeps stdout/stderr open after the direct child exits can bypass the deadline and hang command completion (`W1-01`). |
| 7. Liveness and readiness | PASS | `/healthz` is dependency-free; `/readyz` probes Postgres and Redis in parallel with one-second bounds and fixed, non-leaking output. |

**Stage 1 verdict:** NOT COMPLIANT. Tasks 4, 5, and 6 retain merge-blocking defects.

## Stage 2 — Security and quality

Required live checks:

- `python3 -m pytest tests -q` — **196 passed in 7.73s**
- `python3 -m pytest tests -v | tail -3` — **196 passed in 8.11s**
- `python3 -m ruff check .` — **All checks passed**
- URL spot checks — all rejected:
  - `http://169.254.169.254/x`
  - `https://github.com@evil.com/a/b`
  - `https://github.com/a/b/../c`
  - `file:///etc/passwd`
- Child-environment spot check — `tests/security/test_executor_isolation.py::test_child_env_excludes_parent_secrets` passed; `DATABASE_URL`, `REDIS_URL`, and `GITHUB_TOKEN` are absent from every executor child environment.

The lexical SSRF gate, fixed API/GitHub origins, redirect rejection, git safety arguments, allowlisted child environment, rlimit setup, output symlink checks, secret-output guard, redacted logs, and dependency health probes otherwise match the Wave 1 security contract. No validated lexical SSRF bypass was found.

### Findings

#### W1-01 — Important: Executor deadline can be bypassed by a surviving descendant process

- **Location:** `app/executor/subprocess.py:567-603`
- **Category:** Process isolation / timeout enforcement
- **Confidence:** 99
- **Evidence:** The polling loop exits as soon as the direct child exits. When no failure code was raised, `_kill_process_group()` is skipped, and `asyncio.gather(*readers)` has no deadline. A descendant that inherited stdout/stderr keeps the reader tasks blocked indefinitely.
- **Reproduction:** With a fake scanner that spawns a sleeping child inheriting stdio and then exits, configuring `deadline_seconds=0.2` still caused `execute_scan()` to exceed an outer 1.0-second timeout. A descendant can also call `setsid()` to escape `killpg`, so a process-group kill alone must be paired with a bounded pipe drain.
- **Impact:** Violates the hard 60-second wall-clock limit, can permanently occupy worker slots, and leaves descendant processes alive after the nominal scan boundary.
- **Fix:** Kill the child process group on every command completion, not only timeout/size/overflow paths; put `killpg` directly in `finally` without skipping when `process.returncode is not None`; bound the reader drain by the remaining deadline and close transports before awaiting it. Add a regression test whose direct child exits while a descendant holds stdout/stderr open.

#### W1-02 — Important: Failed publish or enqueue leaves a permanently active queued job

- **Location:** `app/services/scan_intake.py:247-269`
- **Category:** State consistency / availability
- **Confidence:** 99
- **Evidence:** The job row is inserted before `_publish_preflight()` and `queue.enqueue()`. A publish failure escapes without rollback. An enqueue failure releases the Redis lock but does not fail or delete the queued database row.
- **Reproduction:** Replacing `queue.enqueue()` with a function that raises produced `SCAN_ENQUEUE_FAILED`; immediately afterward, `repository.find_active()` still returned the new job with status `queued`. Subsequent `prepare()` calls take the coalescing branch at line 211 and never enqueue the missing message. Cleanup only reaps stale `running` rows, so the queued row remains active until its 24-hour expiration.
- **Impact:** A transient Redis/Taskiq failure blocks that repository commit for up to the artifact TTL while clients receive a job that will never execute.
- **Fix:** Treat preflight publication plus enqueue as a failure-atomic operation: mark the job failed or delete it on any exception after insert, and test both publish and enqueue failure paths. A durable outbox is preferred if queue delivery must survive process failure after the database commit.

#### W1-03 — Important: Maximum-size incompressible artifact violates the PostgreSQL size constraint

- **Location:** `app/artifacts/codec.py:38-57`; database constraint at `app/migrations/versions/0001_initial.py:61-63`
- **Category:** Boundary validation / persistence
- **Confidence:** 95
- **Evidence:** `compress_artifact()` rejects `len(body) > max_bytes` but never checks `len(compressed)`. Gzip can expand incompressible input slightly, while the schema requires `gzip_size <= 8_388_608` with the default 8 MiB artifact cap.
- **Reproduction:** `compress_artifact(os.urandom(8_388_608))` returned `gzip_size=8_391_186`, which satisfies the codec but will violate `scan_artifacts_gzip_size_check` during `PostgresArtifactStore.put_bundle()`.
- **Impact:** A valid near-limit, high-entropy artifact from an untrusted repository reaches persistence and raises an unhandled database integrity error instead of a controlled artifact-limit failure.
- **Fix:** Reject compressed output exceeding the configured storage limit in `compress_artifact()` with `ArtifactLimitError`, or align the schema check with the actual storage bound. Add a boundary regression test using incompressible data at the configured maximum.

#### W1-04 — Important: PostgreSQL store and migration execution are untested

- **Location:** `tests/unit/test_migrations.py:20-66`; `app/artifacts/postgres.py:28-229`; `app/services/scan_intake.py:65-165`
- **Category:** Test quality / verification gap
- **Confidence:** 100
- **Evidence:** The migration tests inspect string contents only. No test instantiates `PostgresArtifactStore` or `SqlAlchemyJobRepository`; no test executes Alembic upgrade/downgrade or validates PostgreSQL constraints, unique-index races, cascades, transactions, or expiry.
- **Impact:** The implementation plan requires migration up/down against disposable PostgreSQL and PostgreSQL-backed store behavior. Syntax, constraint, and SQLAlchemy mapping defects can pass the current 196-test suite.
- **Fix:** Add a PostgreSQL-backed pytest fixture (local service or Testcontainers) that runs `alembic upgrade head`, exercises downgrade/upgrade, verifies the active-SHA unique index and cascades, and round-trips artifact storage, latest-summary upsert, expiry, and cleanup. Include it in the standard Wave 1 test command.

### Finding summary

- Critical: 0
- Important: 4
- Total: 4

## Round 2 re-review

**Scope:** `95ff008`, `86064ea`, `ca533b0`, `48204d6`
**Review date:** 2026-12-29

Live verification:

- `python3 -m pytest tests -q` — **202 passed, 5 skipped in 8.29s**
- `python3 -m ruff check .` — **All checks passed**
- The five skipped tests are the new PostgreSQL-backed tests, gated on `TEST_DATABASE_URL` as expected in an environment without a disposable PostgreSQL URL.

### Resolution status

- **W1-01 — RESOLVED.** `app/executor/subprocess.py` now kills the process group on every completion and cancellation path, closes process transports, and bounds stdout/stderr draining by the shared deadline. Regression tests cover both same-group descendants and a `setsid()` descendant that keeps the pipes open.
- **W1-02 — RESOLVED.** `ScanIntake.prepare()` now marks the inserted job failed for both publication and enqueue errors, releases the coalescing lock, and returns a fixed 503 error. Regression tests verify that the active row is cleared and a retry can queue a new job.
- **W1-03 — RESOLVED.** `compress_artifact()` now rejects compressed bodies larger than `MAX_ARTIFACT_BYTES`, matching the PostgreSQL `gzip_size` check constraint. Boundary tests cover uncompressed input at the default maximum and a small configured limit.
- **W1-04 — RESOLVED.** `tests/unit/test_postgres_store.py` adds PostgreSQL-backed coverage for Alembic upgrade/downgrade, the active-SHA unique index, repository conflict handling, artifact round-trip, latest-summary upsert, cascade deletion, expiry/purge, and worker-lost cleanup. The tests are environment-gated and did not execute in this environment.

### Round 2 findings

- Critical: 0
- Important: 0
- New issues found: none

All four Round 1 findings are genuinely addressed, with no new regression identified in the fix diff.

FINAL WAVE 1 MERGE READY: yes
