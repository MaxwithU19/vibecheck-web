# vibecheck-web v1.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the complete hosted VibeCheck scanner, secure artifact viewer, badge/raw APIs, and stateless Streamable HTTP MCP service for one-click Render deployment.

**Architecture:** A stateless FastAPI web tier gates public GitHub repositories, coalesces scans in Redis, and queues pinned commits to a Taskiq worker over `RedisStreamBroker`. The worker runs the sibling `vibecheck` CLI in a scrubbed, time-limited subprocess, compresses nine artifacts into PostgreSQL, and publishes replayable SSE progress; badges, raw files, the sandboxed viewer, and MCP are projections of those persisted artifacts.

**Tech Stack:** Python 3.11+, FastAPI, Uvicorn, Pydantic v2, async SQLAlchemy 2 with asyncpg, Alembic, Taskiq with taskiq-redis `RedisStreamBroker`, async Redis, httpx, Jinja2, vanilla JavaScript/CSS, pytest, Playwright, Docker, Render.

**Spec:** `docs/plans/v1-master-directive.md` and `docs/plans/v1-architecture.md`. The architecture document is the frozen interface source for every task below.

## Global Constraints

- Python is `>=3.11`; dependencies include FastAPI, async SQLAlchemy 2 + asyncpg, taskiq + taskiq-redis, async redis, Pydantic v2, Jinja2, httpx, and Uvicorn.
- The scanned CLI is `vibecheck>=2.2.1,<3`; report, graph, and brief schema versions are exactly `2.0`, `2.1`, and `2.2`.
- Accept only canonical `https://github.com/{owner}/{repo}`. Reject redirects, credentials, ports, queries, fragments, raw IPs, traversal, non-GitHub hosts, reserved route owners, and non-public repositories.
- Preflight GitHub REST before enqueue. Reject size 0, size greater than `MAX_REPO_KB=100000`, hidden/private, disabled, and missing repositories.
- Clone only into a fresh `mkdtemp`; use `--depth 1 --single-branch --no-tags`, disabled hooks/fsmonitor/symlinks/submodules/LFS, and redirect rejection. The 20-second clone and 60-second scan deadlines are hard caps.
- Child processes receive an allowlisted environment only and never receive `DATABASE_URL`, `REDIS_URL`, `GITHUB_TOKEN`, or proxy variables. Kill the whole process group and remove temp directories in `finally`.
- Never invoke `--ai`, `--open`, `--interactive`, or a user-controlled CLI flag. Use `--offline` when `VIBECHECK_OFFLINE_DEFAULT=true`, the default.
- Artifact iframes always use exactly `sandbox="allow-scripts"` and never `allow-same-origin`. No CDN, remote font, analytics, or JavaScript build step is allowed.
- All state is in Render Postgres and Render Key Value. Do not add a persistent disk, SQLite, or process-local coordination.
- Runtime defaults are fixed: `RATE_FRESH_SCANS_PER_HOUR=5`, `ARTIFACT_TTL_HOURS=24`, `MCP_RATE_LIMIT_PER_MINUTE=60`, `MCP_WAIT_SECONDS=45`, `MCP_MAX_BODY_BYTES=65536`, `META_CACHE_TTL_SECONDS=300`, `SCAN_LOCK_TTL_SECONDS=180`, and `SSE_KEEPALIVE_SECONDS=15`.
- MCP is `POST /mcp`, stateless, JSON-RPC 2.0, `2025-06-18` initialize, `2026-07-28` `server/discover`, 64 KiB request cap, exact Origin validation, and every tool response is at most 32,000 serialized characters.
- Do not push to a remote. Commit each green task locally.

## Review Focus

- A cached GitHub response older than 300 seconds, or a repository that became private after caching, must never authorize a clone; `tests/security/test_preflight_ssrf.py` owns this regression.
- An otherwise valid GitHub URL with encoded separators, userinfo, a port, a redirect, or a private DNS result must fail before any outbound connection; `tests/security/test_url_validator.py` and `test_preflight_ssrf.py` own these cases.
- A hostile repository or binary must not recover the web/worker secrets from its child environment, stderr, artifacts, or logs; `tests/security/test_executor_isolation.py` uses unique canaries and asserts their absence everywhere.
- Two simultaneous fresh requests for one commit must create one active row and one queue message, even if one worker loses its Redis lock; `tests/worker/test_coalescing.py` and the integration test exercise concurrency and reconciliation.
- Generated HTML must remain inert outside its opaque iframe, and clipboard messages from a wrong source/origin/token, oversized text, or burst traffic must be rejected; `tests/ui/test_artifact_sandbox.py` and `tests/redteam/test_iframe_escape.py` own these cases.

---

## File Structure

Wave 1 owns the dependency manifest, configuration, models, persistence, URL/GitHub gate, artifact stores, queue interface, executor, and health application. It must not contain route placeholders for later waves.

```text
pyproject.toml
alembic.ini
app/
  __init__.py
  config.py
  logging.py
  errors.py
  models.py
  db.py
  redis.py
  urls.py
  github.py
  health.py
  factory.py
  cleanup.py
  routes/__init__.py
  security/{rate_limit,coalesce}.py
  services/scan_intake.py
  artifacts/{base,codec,postgres,memory}.py
  executor/{base,subprocess}.py
  queue/{__init__,base}.py
  migrations/{env.py,script.py.mako,versions/0001_initial.py}
tests/
  conftest.py
  unit/**
  security/{test_url_validator,test_preflight_ssrf,test_executor_isolation,test_artifact_bomb}.py
```

Wave 2 tracks add only their assigned route, worker, template, packaging, and test files. Wave 3 adds `app/main.py` and integration/red-team tests. The exact no-overlap matrix is in the architecture's section 16.

---

# Wave 1 — Core infrastructure and security perimeter

### Task 1: Configuration, redacted logging, frozen models, and app factory

**Files:**
- Create: `pyproject.toml`, `app/__init__.py`, `app/config.py`, `app/logging.py`, `app/errors.py`, `app/models.py`, `app/factory.py`, `app/routes/__init__.py`
- Test: `tests/conftest.py`, `tests/unit/test_config.py`, `tests/unit/test_logging.py`, `tests/unit/test_models.py`

**Interfaces:**
- Consumes: none.
- Produces: `Settings`, `get_settings()`, `configure_logging(settings)`, `redact_value(value, secrets)`, `AppError(code, message, status_code)`, and every model in architecture section 4. `create_app(settings, extra_routers=()) -> FastAPI`.

- [ ] **Step 1: Write the failing configuration and model tests**

```python
def test_defaults_are_frozen(monkeypatch):
    monkeypatch.delenv("RATE_FRESH_SCANS_PER_HOUR", raising=False)
    assert get_settings().rate_fresh_scans_per_hour == 5
    assert get_settings().artifact_ttl_hours == 24
    assert get_settings().vibecheck_offline_default is True

def test_repo_ref_rejects_uppercase_sha():
    with pytest.raises(ValidationError):
        RepoRef(owner="octocat", name="hello-world", repo_id=1,
                default_branch="main", sha="A" * 40)

def test_models_forbid_extra_fields():
    with pytest.raises(ValidationError):
        SeverityCounts(fix_now=0, fix_soon=0, minor=0, unknown=1)
```

Add a logging canary test that logs `secret-canary-value` through the configured logger and asserts the serialized record contains `[REDACTED]` and not the canary.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/unit/test_config.py tests/unit/test_models.py tests/unit/test_logging.py -v`  
Expected: collection fails because the modules do not exist.

- [ ] **Step 3: Implement the frozen contracts**

Add the pinned core dependencies and optional `dev`/`e2e` groups to `pyproject.toml`. Implement strict environment parsing with the architecture defaults and production checks. Configure JSON logs with timestamp, level, event, request/job IDs, and a secret-redacting processor. Implement all Pydantic models exactly as in architecture section 4. Make `create_app()` attach settings and session factories to `app.state`, install exception handlers, and include the supplied routers without importing Wave 2 modules.

- [ ] **Step 4: Verify the green unit suite and formatting**

Run: `python3 -m pytest tests/unit/test_config.py tests/unit/test_models.py tests/unit/test_logging.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app tests && python3 -m ruff format --check app tests`  
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml app tests/conftest.py tests/unit
git commit -m "feat: add v1 configuration, models, and logging"
```

### Task 2: Canonical GitHub repository URL validator

**Files:**
- Create: `app/urls.py`
- Test: `tests/security/test_url_validator.py`

**Interfaces:**
- Consumes: `RepoRef` from Task 1.
- Produces: `parse_github_url(value: str) -> RepoRefInput` and `parse_route_repo(owner: str, repo: str) -> RepoRefInput`, where `RepoRefInput` contains only validated `owner` and `name`; `canonical_github_url(owner, name) -> str`.

- [ ] **Step 1: Write the attack corpus and acceptance tests**

```python
@pytest.mark.parametrize("value", [
    "https://github.com/octocat/Hello-World",
    "https://github.com/a/under_score",
])
def test_accepts_canonical(value):
    parsed = parse_github_url(value)
    assert canonical_github_url(parsed.owner, parsed.name) == value

@pytest.mark.parametrize("value", [
    "http://github.com/a/b",
    "https://user:pass@github.com/a/b",
    "https://github.com:443/a/b",
    "https://github.com/a/b?x=1",
    "https://github.com/a/b#x",
    "https://github.com/a/../b",
    "https://github.com/a/%2e%2e",
    "https://127.0.0.1/a/b",
    "https://github.com.evil.test/a/b",
    "file:///etc/passwd",
])
def test_rejects_noncanonical(value):
    with pytest.raises(InvalidRepoUrl):
        parse_github_url(value)
```

Add tests that `parse_route_repo("api", "thing")`, `.git` repository suffixes, control bytes, and trailing slashes are rejected.

- [ ] **Step 2: Run the test and verify failure**

Run: `python3 -m pytest tests/security/test_url_validator.py -v`  
Expected: import failure for `app.urls`.

- [ ] **Step 3: Implement strict lexical parsing**

Reject before DNS or HTTP: scheme must be `https`; netloc must equal `github.com` with no userinfo/port; path has exactly two non-empty segments; no percent-encoding, backslash, query, fragment, dot segment, `.git` suffix, whitespace, or control byte. Apply the exact GitHub owner/repo patterns and reserved owner set from architecture section 9. Build canonical URLs only through `canonical_github_url`.

- [ ] **Step 4: Verify all parser cases**

Run: `python3 -m pytest tests/security/test_url_validator.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/urls.py tests/security/test_url_validator.py`

- [ ] **Step 5: Commit**

```bash
git add app/urls.py tests/security/test_url_validator.py
git commit -m "feat: enforce canonical GitHub repository URLs"
```

### Task 3: GitHub public-repository preflight with bounded metadata cache

**Files:**
- Create: `app/github.py`, `app/redis.py`
- Test: `tests/unit/test_github_preflight.py`, `tests/security/test_preflight_ssrf.py`

**Interfaces:**
- Consumes: `Settings`, `RepoRefInput`, `RepoRef`.
- Produces: `GitHubPreflight(settings, http_client, redis).resolve(owner, name) -> RepoRef`; `RedisConnections.from_settings(settings)` with `client` and `pubsub_client`.

- [ ] **Step 1: Write failing preflight tests with an injected httpx transport**

```python
async def test_resolves_public_repo_without_redirects(settings):
    transport = httpx.MockTransport(handler)
    result = await GitHubPreflight(settings, client, redis).resolve("octocat", "Hello-World")
    assert result.sha == "a" * 40
    assert result.default_branch == "main"

@pytest.mark.parametrize(("payload", "code"), [
    ({"private": True, "visibility": "private"}, "REPO_UNAVAILABLE"),
    ({"size": 0, "private": False, "visibility": "public"}, "REPO_EMPTY"),
    ({"size": 100001, "private": False, "visibility": "public"}, "REPO_TOO_LARGE"),
])
async def test_rejects_ineligible_repo(payload, code):
    with pytest.raises(GitHubPreflightError) as error:
        await preflight.resolve("owner", "repo")
    assert error.value.code == code
```

The security test asserts every redirect response and a private-address DNS result fail before the branch request; a cache entry is reused only inside 300 seconds and is never written after failure.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/unit/test_github_preflight.py tests/security/test_preflight_ssrf.py -v`  
Expected: import failure for `app.github`.

- [ ] **Step 3: Implement preflight and cache**

Use fixed base URLs `https://api.github.com`, `follow_redirects=False`, a 5-second timeout, `Accept: application/vnd.github+json`, and `X-GitHub-Api-Version: 2022-11-28`. Validate resolved addresses as globally routable before connecting. Request `/repos/{owner}/{repo}` then `/repos/{owner}/{repo}/branches/{quoted_default_branch}`. Reject any non-public, disabled, empty, oversized, malformed, or non-40-hex result. Cache only successful `RepoRef` plus `checked_at` under `repo:meta:{owner}:{repo}` for 300 seconds. A token is sent only to the fixed API origin and never included in errors.

- [ ] **Step 4: Verify preflight, SSRF, and logging**

Run: `python3 -m pytest tests/unit/test_github_preflight.py tests/security/test_preflight_ssrf.py -v`  
Expected: PASS, including the token canary absence assertion.  
Run: `python3 -m ruff check app/github.py app/redis.py`

- [ ] **Step 5: Commit**

```bash
git add app/github.py app/redis.py tests/unit/test_github_preflight.py tests/security/test_preflight_ssrf.py
git commit -m "feat: add public GitHub preflight and metadata cache"
```

### Task 4: Artifact store, compression guards, and PostgreSQL migration

**Files:**
- Create: `alembic.ini`, `app/db.py`, `app/artifacts/base.py`, `app/artifacts/codec.py`, `app/artifacts/postgres.py`, `app/artifacts/memory.py`, `app/cleanup.py`, `app/migrations/env.py`, `app/migrations/script.py.mako`, `app/migrations/versions/0001_initial.py`
- Test: `tests/unit/test_artifacts.py`, `tests/unit/test_cleanup.py`, `tests/unit/test_migrations.py`, `tests/security/test_artifact_bomb.py`

**Interfaces:**
- Consumes: `ScanJob`, `ScanBundle`, `ArtifactKind`, `ArtifactPayload`, `RepoSummary`, `Settings`.
- Produces: `ArtifactStore` protocol; `PostgresArtifactStore`, `MemoryArtifactStore`, `PurgeResult`, `compress_artifact(body)`, `decompress_artifact(row)`, SQLAlchemy row models, and `run_cleanup(session, store, now)`.

- [ ] **Step 1: Write failing storage and bomb-guard tests**

```python
async def test_memory_store_round_trip_and_latest(memory_store, complete_job, complete_bundle):
    await memory_store.put_bundle(complete_job, complete_bundle)
    got = await memory_store.get_artifact("o", "r", "a" * 40, ArtifactKind.BRIEF_MD)
    assert got.body == complete_bundle.artifacts[ArtifactKind.BRIEF_MD]
    assert (await memory_store.get_latest_summary("o", "r")).sha == "a" * 40

async def test_rejects_expansion_ratio_above_100(memory_store, bomb_bundle):
    with pytest.raises(ArtifactLimitError, match="expansion"):
        await memory_store.put_bundle(bomb_bundle.job, bomb_bundle.bundle)
```

Migration tests assert the three table names, primary keys, the active-SHA partial unique index, cascade delete, and JSONB `summary`. Cleanup tests assert `WORKER_LOST` at five minutes and TTL deletion at the injected clock.

- [ ] **Step 2: Run migrations and storage tests; verify failure**

Run: `python3 -m pytest tests/unit/test_artifacts.py tests/unit/test_cleanup.py tests/security/test_artifact_bomb.py -v`  
Expected: import failure.  
Run: `python3 -m pytest tests/unit/test_migrations.py -v`  
Expected: no migration exists.

- [ ] **Step 3: Implement the store and migration**

Implement the architecture section 5 DDL verbatim and SQLAlchemy mappings. Use deterministic gzip (`compresslevel=6`, `mtime=0`), exact SHA-256, strict media types, all-nine-kind validation, body/bundle limits, and a 100:1 read expansion guard. Make `put_bundle` transactional and upsert `repo_latest` only for a newer `updated_at`. Implement the memory store with copied byte buffers and injected clock. Implement cleanup reaping and expiry deletion.

- [ ] **Step 4: Apply the migration and verify PostgreSQL-backed behavior**

Run: `alembic upgrade head` against a disposable PostgreSQL database.  
Run: `python3 -m pytest tests/unit/test_artifacts.py tests/unit/test_cleanup.py tests/unit/test_migrations.py tests/security/test_artifact_bomb.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/artifacts app/cleanup.py app/db.py app/migrations`

- [ ] **Step 5: Commit**

```bash
git add alembic.ini app/db.py app/artifacts app/cleanup.py app/migrations tests/unit/test_artifacts.py tests/unit/test_cleanup.py tests/unit/test_migrations.py tests/security/test_artifact_bomb.py
git commit -m "feat: add artifact storage and PostgreSQL schema"
```

### Task 5: Sliding-window rate limiter, coalescing, and scan intake

**Files:**
- Create: `app/security/rate_limit.py`, `app/security/coalesce.py`, `app/services/scan_intake.py`, `app/queue/base.py`, `app/queue/__init__.py`
- Test: `tests/unit/test_rate_limit.py`, `tests/unit/test_coalescing.py`, `tests/unit/test_scan_intake.py`

**Interfaces:**
- Consumes: `GitHubPreflight`, `RedisConnections`, `ArtifactStore`, `ScanJob`, `RepoRef`, database session factory.
- Produces: `SlidingWindowLimiter.allow(scope, ip, limit, window_seconds) -> RateLimitDecision`; `ScanCoalescer.acquire/renew/get/release`; `ScanQueue.enqueue(ScanQueueMessage) -> None`; `ScanIntake.prepare(repo, ip_hash) -> ScanIntakeResult`.

- [ ] **Step 1: Write concurrency and expiry tests**

```python
async def test_hundred_concurrent_requests_create_one_job(redis, intake):
    results = await asyncio.gather(*(intake.prepare(repo, "ip-hash") for _ in range(100)))
    assert sum(result.disposition == "queued" for result in results) == 1
    assert len({result.job.job_id for result in results}) == 1
    assert await memory_queue.count() == 1

async def test_coalesced_request_does_not_consume_rate_limit(limiter, intake):
    first = await intake.prepare(repo, "ip-hash")
    second = await intake.prepare(repo, "ip-hash")
    assert second.disposition == "coalesced"
    assert await limiter.count("scan", "ip-hash") == 1
```

Also assert rate denial returns the ceiling retry time, stale lock cleanup releases only a matching owner token, and a unique-index race resolves to the active row.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/unit/test_rate_limit.py tests/unit/test_coalescing.py tests/unit/test_scan_intake.py -v`  
Expected: import failure.

- [ ] **Step 3: Implement atomic Redis operations and intake ordering**

Implement the two sorted-set Lua operations with server time and exact key formats from architecture section 6. Implement compare-and-delete and compare-and-renew Lua scripts for `lock:scan:{owner}:{repo}:{sha}`. Intake checks equal-SHA artifact, checks the existing lock/active row, spends one rate-limit unit only for a fresh job, writes and publishes the `preflight` event under the frozen state contract, inserts the job, then enqueues. It resolves active-index races by returning the winning row and does not enqueue twice. Define `ScanQueue` as an async Protocol and a test memory queue outside production modules.

- [ ] **Step 4: Verify concurrency and rate behavior**

Run: `python3 -m pytest tests/unit/test_rate_limit.py tests/unit/test_coalescing.py tests/unit/test_scan_intake.py -v`  
Expected: PASS, including the 100-request race.  
Run: `python3 -m ruff check app/security app/services app/queue`

- [ ] **Step 5: Commit**

```bash
git add app/security app/services/scan_intake.py app/queue tests/unit/test_rate_limit.py tests/unit/test_coalescing.py tests/unit/test_scan_intake.py
git commit -m "feat: add rate limiting and scan coalescing"
```

### Task 6: Isolated subprocess scan executor

**Files:**
- Create: `app/executor/base.py`, `app/executor/subprocess.py`
- Test: `tests/unit/test_subprocess_executor.py`, `tests/security/test_executor_isolation.py`

**Interfaces:**
- Consumes: `ExecutionRequest`, `ExecutionResult`, `ScanStage`, `RepoSummary`, `Settings`.
- Produces: `ScanExecutor` protocol, `ProgressCallback`, and `SubprocessScanExecutor(settings, vibecheck_bin).execute_scan(req, progress_cb)`.

- [ ] **Step 1: Write failing argv, environment, timeout, and cleanup tests**

```python
async def test_child_env_is_exactly_allowlisted(fake_executor):
    await fake_executor.execute_scan(request, noop_progress)
    observed = json.loads((fake_executor.root / "env.json").read_text())
    assert observed == EXPECTED_ENV
    assert "GITHUB_TOKEN" not in observed
    assert "DATABASE_URL" not in observed

async def test_timeout_kills_process_group_and_removes_temp(fake_executor, slow_binary):
    with pytest.raises(ScanExecutionError) as error:
        await fake_executor.execute_scan(request, noop_progress)
    assert error.value.code in {"CLONE_TIMEOUT", "SCAN_TIMEOUT"}
    assert list(Path("/tmp").glob("vibecheck-scan-*")) == []
```

Security tests run a fake child that prints `secret-canary-9f5c` and assert no response, log, or artifact contains it. Another test creates an output symlink outside `out` and asserts `INVALID_ARTIFACT`.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/unit/test_subprocess_executor.py tests/security/test_executor_isolation.py -v`  
Expected: import failure.

- [ ] **Step 3: Implement the exact execution sequence**

Implement architecture section 8: fresh mode-0700 temp root, allowlisted env, exact Git safety arguments and clone flags, SHA verification, three CLI calls with fixed flags, shared deadline, process-group termination, rlimit pre-exec setup, bounded stderr, size monitoring, regular-file containment, JSON schema checks, secret canary rejection, and `finally` cleanup. Convert only fixed messages into `ExecutionResult` failures.

- [ ] **Step 4: Verify executor behavior**

Run: `python3 -m pytest tests/unit/test_subprocess_executor.py tests/security/test_executor_isolation.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/executor`

- [ ] **Step 5: Commit**

```bash
git add app/executor tests/unit/test_subprocess_executor.py tests/security/test_executor_isolation.py
git commit -m "feat: add isolated vibecheck scan executor"
```

### Task 7: Liveness and readiness endpoints

**Files:**
- Create: `app/health.py`
- Modify: `app/factory.py`
- Test: `tests/unit/test_health.py`

**Interfaces:**
- Consumes: `create_app`, `Settings`, database engine, Redis connections.
- Produces: `router` exposing `GET /healthz` and `GET /readyz`; readiness returns component status without secrets.

- [ ] **Step 1: Write the failing readiness tests**

```python
async def test_healthz_does_not_touch_dependencies(client, broken_postgres):
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

async def test_readyz_fails_closed_without_redis(client, broken_redis):
    response = await client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["redis"] == "error"
    assert "redis://" not in response.text
```

- [ ] **Step 2: Run the test and verify failure**

Run: `python3 -m pytest tests/unit/test_health.py -v`  
Expected: 404 on both routes.

- [ ] **Step 3: Implement health and dependency probes**

Use `SELECT 1` with a one-second timeout for Postgres and `PING` with a one-second timeout for Redis, in parallel. Do not leak exception text. Register the router in the core application factory.

- [ ] **Step 4: Verify the endpoints and lint**

Run: `python3 -m pytest tests/unit/test_health.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/health.py app/factory.py tests/unit/test_health.py`

- [ ] **Step 5: Commit**

```bash
git add app/health.py app/factory.py tests/unit/test_health.py
git commit -m "feat: add liveness and dependency readiness endpoints"
```

---

# Wave 2 — Parallel product tracks

Wave 2A owns the worker and SSE path; 2B owns pages and artifact embedding; 2C owns badge, raw, and MCP; 2D owns packaging. These tracks consume Wave 1 interfaces and do not edit Wave 1 files.

### Task 8: Taskiq worker and scan pipeline (2A)

**Files:**
- Create: `app/queue/taskiq.py`, `app/worker/__init__.py`, `app/worker/main.py`, `app/worker/pipeline.py`, `app/sse.py`
- Test: `tests/worker/test_pipeline.py`, `tests/worker/test_taskiq_queue.py`

**Interfaces:**
- Consumes: `ScanQueue`, `ScanQueueMessage`, `ScanExecutor`, `ArtifactStore`, `PostgresArtifactStore`, `JobEventPublisher`.
- Produces: `TaskiqScanQueue.enqueue`, Taskiq broker/task named `vibecheck.scan.execute`, and `run_scan_job(message, executor, store, publisher) -> ExecutionResult`.

- [ ] **Step 1: Write failing pipeline state tests**

```python
async def test_pipeline_persists_all_artifacts_before_complete(job_repo, store, queue_executor, events):
    result = await run_scan_job(message, queue_executor, store, events)
    assert result.status == ScanJobStatus.COMPLETE
    assert set((await store.get_latest_summary("o", "r")).artifact_kinds) == set(ArtifactKind)
    assert [event.event for event in events] == [
        ScanStage.CLONING, ScanStage.SCANNING, ScanStage.MAPPING,
        ScanStage.BRIEFING, ScanStage.SAVING, ScanStage.COMPLETE,
    ]

async def test_failure_marks_job_and_does_not_publish_complete(job_repo, failing_executor, events):
    result = await run_scan_job(message, failing_executor, store, events)
    assert result.status == ScanJobStatus.FAILED
    assert events[-1].event == ScanStage.FAILED
```

Add a queue-contract test that `TaskiqScanQueue.enqueue` puts one `ScanQueueMessage` on `taskiq:stream:vibecheck:scan` and worker acknowledgements do not delete the stream.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/worker/test_pipeline.py tests/worker/test_taskiq_queue.py -v`  
Expected: import failure.

- [ ] **Step 3: Implement the worker**

Construct `RedisStreamBroker` with stream `taskiq:stream:vibecheck:scan` and consumer group `taskiq:group:vibecheck-worker`. Register task `vibecheck.scan.execute`. The pipeline sets `running` and heartbeat, renews the lock after each stage, forwards progress through the publisher, writes the complete bundle transactionally, releases the lock on terminal outcome, and records `WORKER_LOST` only through cleanup if it cannot finish. Validate the message job ID against the database before execution.

- [ ] **Step 4: Verify worker behavior**

Run: `python3 -m pytest tests/worker/test_pipeline.py tests/worker/test_taskiq_queue.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/worker app/queue/taskiq.py`

- [ ] **Step 5: Commit**

```bash
git add app/queue/taskiq.py app/worker app/sse.py tests/worker
git commit -m "feat: add Taskiq worker scan pipeline"
```

### Task 9: Job pages and replayable SSE API (2A)

**Files:**
- Create: `app/routes/jobs.py`
- Modify: `app/sse.py`
- Test: `tests/api/test_jobs.py`, `tests/api/test_sse.py`

**Interfaces:**
- Consumes: `JobEventPublisher`, `JobState`, `ArtifactStore`, database job repository.
- Produces: `JobEventPublisher.publish(event)`; `router` with `GET /jobs/{job_id}` and `GET /api/jobs/{job_id}/events`.

- [ ] **Step 1: Write failing replay and deduplication tests**

```python
async def test_reconnect_replays_only_newer_events(client, completed_events):
    response = await client.get(
        "/api/jobs/00000000-0000-4000-8000-000000000001/events",
        headers={"Last-Event-ID": "2", "Accept": "text/event-stream"},
    )
    body = (await response.aread()).decode()
    assert "id: 3" in body and "id: 4" in body
    assert "id: 1" not in body and "id: 2" not in body

async def test_publisher_persists_before_publishing(redis, state_key, channel):
    event = await publisher.publish(stage="scanning", data={"artifact": "scan"})
    stored = json.loads(await redis.get(state_key))
    assert stored["events"][-1]["seq"] == event.seq
```

Assert terminal closure, 404 for an unknown UUID, a 15-second keepalive comment, and no duplicate when a published event is also in the snapshot.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/api/test_jobs.py tests/api/test_sse.py -v`  
Expected: 404/import failure.

- [ ] **Step 3: Implement event publication and streaming**

Use the state/publish order and reconnect algorithm from architecture section 10. The job page returns 303 to the viewer for complete jobs and renders the status template otherwise. SSE subscribes before reading state, streams replay then live events, deduplicates by `seq`, uses the fixed headers, and closes after terminal events.

- [ ] **Step 4: Verify job routes and SSE**

Run: `python3 -m pytest tests/api/test_jobs.py tests/api/test_sse.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/sse.py app/routes/jobs.py`

- [ ] **Step 5: Commit**

```bash
git add app/sse.py app/routes/jobs.py tests/api
git commit -m "feat: add job progress pages and replayable SSE"
```

### Task 10: Landing, URL-swap intake, and three-tab viewer (2B)

**Files:**
- Create: `app/routes/pages.py`, `app/templates/base.html`, `app/templates/landing.html`, `app/templates/job.html`, `app/templates/viewer.html`, `app/static/app.css`, `app/static/job.js`, `app/static/viewer.js`
- Test: `tests/ui/test_pages.py`, `tests/ui/test_viewer.py`

**Interfaces:**
- Consumes: `parse_github_url`, `GitHubPreflight`, `ScanIntake`, `ArtifactStore`, database job lookup, `RepoSummary`.
- Produces: `router` for `GET /`, `POST /api/scans`, `GET /{owner}/{repo}`, and `GET /r/{owner}/{repo}/{short_sha}`; accessible HTML with no inline script/style.

- [ ] **Step 1: Write failing page and flow tests**

```python
async def test_url_swap_redirects_cached_scan(client, cached_repo):
    response = await client.get("/octocat/Hello-World", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/r/octocat/Hello-World/aaaaaaa"

async def test_viewer_has_three_tabs_and_sandboxed_frames(client, completed_scan):
    response = await client.get("/r/octocat/Hello-World/aaaaaaa")
    html = response.text
    assert html.count('role="tab"') == 3
    assert html.count('sandbox="allow-scripts"') == 3
    assert "allow-same-origin" not in html
```

Add checks for 303 fresh/coalesced job redirect, reserved-route blocking, input form accessibility, dark/light switch persistence, and the three fixed demo repositories.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/ui/test_pages.py tests/ui/test_viewer.py -v`  
Expected: 404 or missing template.

- [ ] **Step 3: Implement the pages**

Use Jinja2 autoescape, semantic headings, a labelled URL input, and external CSS/JS only. `GET /{owner}/{repo}` performs preflight, equal-SHA cache check, then `ScanIntake.prepare`, returning 302/303 as defined. `POST /api/scans` returns the fixed JSON response and status. The viewer header shows repository, short SHA, readiness, counts, four lens badges, timestamp, and the required copy/download/rescan actions. The three tabs load the three artifact iframes.

- [ ] **Step 4: Verify rendering and accessibility basics**

Run: `python3 -m pytest tests/ui/test_pages.py tests/ui/test_viewer.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/routes/pages.py`

- [ ] **Step 5: Commit**

```bash
git add app/routes/pages.py app/templates app/static/app.css app/static/job.js app/static/viewer.js app/routes/pages.py tests/ui/test_pages.py tests/ui/test_viewer.py
git commit -m "feat: add landing, scan intake, and three-tab viewer"
```

### Task 11: Sandboxed artifact delivery and clipboard bridge (2B)

**Files:**
- Create: `app/routes/artifacts.py`, `app/static/artifact-bridge.js`
- Modify: `app/static/viewer.js`, `app/templates/viewer.html`
- Test: `tests/ui/test_artifact_sandbox.py`

**Interfaces:**
- Consumes: `ArtifactStore.get_artifact`, `ArtifactPayload`, `Settings.primary_origin`, `Settings.artifact_origin`.
- Produces: `GET /artifacts/{owner}/{repo}/{short_sha}/{kind}` and the version-1 `vibecheck:clipboard:*` message protocol.

- [ ] **Step 1: Write failing headers and bridge validation tests**

```python
async def test_artifact_headers_forbid_iframe_escape(client, completed_scan):
    response = await client.get("/artifacts/o/r/aaaaaaa/brief.html")
    assert response.headers["content-security-policy"].endswith("frame-ancestors http://localhost:8000")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "set-cookie" not in response.headers

def test_bridge_rejects_wrong_token_and_oversized_text():
    assert bridge.validate(request(token="bad", text="ok")) == "bad_token"
    assert bridge.validate(request(token=good_token, text="x" * 65537)) == "too_large"
```

The browser test asserts a wrong source/origin cannot trigger clipboard write, 11 rapid requests produce `rate_limited`, and the fallback textarea is keyboard accessible.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/ui/test_artifact_sandbox.py -v`  
Expected: 404/source missing.

- [ ] **Step 3: Implement secure delivery and the bridge**

Return 304 before body on ETag match. Apply exact CSP, CORP, permissions, nosniff, referrer, and no-cookie rules from architecture section 13. Set iframe attributes in the viewer and inject the bridge client only into HTML artifacts. Implement the nonce handshake, source/origin/token validation, 65,536-byte cap, request ID check, 10/10-second limiter, two-second timeout, and no-HTML clipboard path.

- [ ] **Step 4: Verify the sandbox contract**

Run: `python3 -m pytest tests/ui/test_artifact_sandbox.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/routes/artifacts.py`

- [ ] **Step 5: Commit**

```bash
git add app/routes/artifacts.py app/static/artifact-bridge.js app/static/viewer.js app/templates/viewer.html tests/ui/test_artifact_sandbox.py
git commit -m "feat: sandbox artifacts and add clipboard bridge"
```

### Task 12: Raw exports, summary JSON, and SVG badge (2C)

**Files:**
- Create: `app/raw.py`, `app/badge.py`, `app/routes/raw.py`, `app/routes/badge.py`
- Test: `tests/services/test_raw.py`, `tests/services/test_badge.py`

**Interfaces:**
- Consumes: `ArtifactStore`, `RepoSummary`, `ReadinessVerdict`, `ArtifactKind`.
- Produces: `render_badge(summary, style) -> bytes`; `sanitize_mermaid(text) -> str`; routes `GET /{owner}/{repo}.md`, `GET /{owner}/{repo}.mmd`, `GET /api/r/{owner}/{repo}/{short_sha}/summary.json`, and `GET /badge/{owner}/{repo}.svg`.

- [ ] **Step 1: Write failing golden and escaping tests**

```python
@pytest.mark.parametrize(("verdict", "text", "color"), [
    (ReadinessVerdict.READY, "ready", "#1a7f37"),
    (ReadinessVerdict.FIX_BEFORE_LAUNCH, "fix soon", "#8a5a00"),
    (ReadinessVerdict.DO_NOT_DEPLOY, "blocked", "#b42318"),
    (ReadinessVerdict.UNKNOWN, "no scan", "#57606a"),
])
def test_badge_contract(verdict, text, color):
    svg = render_badge(summary(verdict), "flat-square").decode()
    assert f'>{text}</text>' in svg
    assert color in svg
    assert 'rx="0"' in svg

def test_badge_escapes_hostile_label():
    svg = render_badge(summary(label="<script>&"), "flat").decode()
    assert "<script>" not in svg and "&lt;script&gt;&amp;" in svg
```

Add `.mmd` tests for directive stripping, script-tag rejection, control-byte removal, and 65,536-byte truncation; raw Markdown must be returned byte-for-byte after UTF-8 validation.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/services/test_raw.py tests/services/test_badge.py -v`  
Expected: import failure.

- [ ] **Step 3: Implement raw, summary, and badge routes**

Use `repo_latest` or exact-SHA completed lookup, never filesystem paths. Enforce ETags and 304. Serve Markdown as text, Mermaid as sanitized plain text, JSON as `RepoSummary`, and badge with exact verdict mapping, dimensions, radius, escaping, cache TTL, and headers from architecture sections 9 and 12.

- [ ] **Step 4: Verify raw and badge contracts**

Run: `python3 -m pytest tests/services/test_raw.py tests/services/test_badge.py -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/raw.py app/badge.py app/routes/raw.py app/routes/badge.py`

- [ ] **Step 5: Commit**

```bash
git add app/raw.py app/badge.py app/routes/raw.py app/routes/badge.py tests/services/test_raw.py tests/services/test_badge.py
git commit -m "feat: add raw exports and SVG badges"
```

### Task 13: Stateless Streamable HTTP MCP endpoint (2C)

**Files:**
- Create: `app/mcp/__init__.py`, `app/mcp/protocol.py`, `app/mcp/tools.py`, `app/mcp/budget.py`, `app/routes/mcp.py`
- Test: `tests/mcp/test_protocol.py`, `tests/mcp/test_tools.py`, `tests/mcp/test_budget.py`

**Interfaces:**
- Consumes: `ScanIntake`, `ArtifactStore`, `GitHubPreflight`, `RepoSummary`, `McpToolResult`.
- Produces: `router` for `POST /mcp`, `OPTIONS /mcp`, and 405 handling; `handle_jsonrpc(request, context)`; four frozen tool schemas; deterministic `enforce_budget(payload, tool)`.

- [ ] **Step 1: Write failing protocol, Origin, and budget tests**

```python
async def test_initialize_2025_contract(client, mcp_headers):
    response = await client.post("/mcp", headers=mcp_headers, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
    })
    assert response.json()["result"]["protocolVersion"] == "2025-06-18"
    assert response.json()["result"]["capabilities"]["tools"] == {"listChanged": False}

@pytest.mark.parametrize("origin", ["https://evil.test", "null", "http://localhost:8000.evil.test"])
async def test_origin_mismatch_is_403(client, mcp_headers, origin):
    response = await client.post("/mcp", headers={**mcp_headers, "Origin": origin},
                                 json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 403

async def test_response_never_exceeds_budget(complete_artifacts):
    payload = await call_tool("vibecheck_web_scan", {"repo_url": URL}, complete_artifacts)
    text = payload.content[0].text
    assert len(text) <= 32000
    assert payload.structured_content == json.loads(text)
```

Add tests for 202 notifications, 64 KiB 413, content-type 415, GET/DELETE 405 with Allow, absent Origin allowed, discover shape, batch rejection, every JSON-RPC code, exact tool schemas, 45-second cache/wait behavior, and all four projections.

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/mcp -v`  
Expected: 404/import failure.

- [ ] **Step 3: Implement protocol, tools, and budget enforcement**

Implement architecture section 11 exactly. Use a Context object for dependencies; never store session state. Validate body length before JSON parsing and content/accept types before dispatch. Return canonical JSON in `content[0].text` and identical `structuredContent`. The budget function applies the fixed per-tool trim order and returns `incomplete=true` whenever it removes data.

- [ ] **Step 4: Verify MCP contracts**

Run: `python3 -m pytest tests/mcp -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/mcp app/routes/mcp.py`

- [ ] **Step 5: Commit**

```bash
git add app/mcp app/routes/mcp.py tests/mcp
git commit -m "feat: add stateless Streamable HTTP MCP"
```

### Task 14: Docker, Render Blueprint, Compose, CI, and README (2D)

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `render.yaml`, `.github/workflows/ci.yml`, `README.md`, `scripts/render_validate.sh`
- Test: `tests/packaging/test_render.py`, `tests/packaging/test_dockerfile.py`

**Interfaces:**
- Consumes: application entrypoints `app.main:app`, web command, worker command, and `python -m app.cleanup`.
- Produces: one image used by web, worker, and cron; Render services `vibecheck-web`, `vibecheck-worker`, `vibecheck-cleanup`, Key Value `vibecheck-kv`, and Postgres.

- [ ] **Step 1: Write failing packaging assertions**

```python
def test_render_blueprint_contract():
    doc = yaml.safe_load(Path("render.yaml").read_text())
    kv = next(item for item in doc["services"] if item.get("name") == "vibecheck-kv")
    assert kv["type"] == "keyvalue"
    assert kv["ipAllowList"] == []
    assert not any("disk" in item for item in doc.get("services", []))

def test_dockerfile_is_multi_stage_nonroot_and_bundles_vibecheck():
    text = Path("Dockerfile").read_text()
    assert "FROM python:3.11" in text
    assert "USER vibecheck" in text
    assert "vibecheck>=2.2.1,<3" in text
```

- [ ] **Step 2: Run the tests and verify failure**

Run: `python3 -m pytest tests/packaging -v`  
Expected: missing files.

- [ ] **Step 3: Implement the deployment assets**

Create a multi-stage image installing `vibecheck>=2.2.1,<3` and the seven scanner binaries, creating a non-root user, and exposing Uvicorn on `$PORT`. Compose defines web, worker, postgres, and redis health checks. `render.yaml` defines the Docker web service, worker, hourly cron, Render Postgres, and `vibecheck-kv` with `type: keyvalue` and `ipAllowList: []`; set `preDeployCommand: alembic upgrade head`. CI runs tests, Ruff, Render validation, Docker build, and non-root smoke. README records local and Render setup without promising unsupported features.

- [ ] **Step 4: Validate packaging and Render schema**

Run: `python3 -m pytest tests/packaging -v`  
Run: `render blueprints validate render.yaml`  
Run: `docker compose config`  
Expected: all PASS/exit 0.  
Run: `python3 -m ruff check tests/packaging`

- [ ] **Step 5: Commit**

```bash
git add Dockerfile .dockerignore docker-compose.yml render.yaml .github/workflows/ci.yml README.md scripts/render_validate.sh tests/packaging
git commit -m "build: add Docker, Compose, Render, and CI packaging"
```

---

# Wave 3 — Integration, red team, and release gate

### Task 15: Assemble the production application and end-to-end queue path

**Files:**
- Create: `app/main.py`
- Test: `tests/integration/test_full_scan_flow.py`, `tests/integration/test_mcp_cached.py`, `tests/integration/test_cleanup_job.py`

**Interfaces:**
- Consumes: all Wave 1 and Wave 2 routers/services and `create_app`.
- Produces: `app: FastAPI`, Uvicorn entrypoint, and a fully wired web/worker stack.

- [ ] **Step 1: Write the failing integration flow**

```python
async def test_url_swap_to_complete_artifacts(stack, public_github, fake_executor):
    accepted = await stack.client.get("/owner/repo", follow_redirects=False)
    job_id = UUID(accepted.headers["location"].rsplit("/", 1)[-1])
    await stack.drain_worker()
    viewer = await stack.client.get(f"/r/owner/repo/{SHA[:7]}")
    assert viewer.status_code == 200
    assert await stack.store.count_artifacts(job_id) == 9

    cached_mcp = await stack.mcp_tool("vibecheck_web_map", {"repo_url": URL})
    assert cached_mcp.is_error is False
    assert cached_mcp.structured_content["state"] == "complete"
```

Add a queue-loss recovery test: delete the lock and job state after enqueue, run cleanup after five minutes, and assert the orphan is marked failed and a later request can create a new job.

- [ ] **Step 2: Run the integration test and verify failure**

Run: `python3 -m pytest tests/integration/test_full_scan_flow.py -v`  
Expected: `app.main` import failure.

- [ ] **Step 3: Assemble routers and lifecycle**

Create `app/main.py` only: instantiate `Settings` and shared clients, construct each concrete service, pass them to `create_app`, include all routers in the architecture's route order, mount `/static`, and dispose pools on shutdown. Do not add business logic or edit track-owned files.

- [ ] **Step 4: Verify the full path**

Run: `python3 -m pytest tests/integration -v`  
Expected: PASS.  
Run: `python3 -m ruff check app/main.py`

- [ ] **Step 5: Commit**

```bash
git add app/main.py tests/integration
git commit -m "feat: assemble the v1 web and worker stack"
```

### Task 16: Security red-team and Playwright live audit

**Files:**
- Create: `tests/redteam/test_ssrf.py`, `tests/redteam/test_git_isolation.py`, `tests/redteam/test_secret_leak.py`, `tests/redteam/test_iframe_escape.py`, `tests/redteam/test_mcp.py`, `tests/e2e/test_viewer.py`, `tests/e2e/test_mcp.py`
- Test: the same files.

**Interfaces:**
- Consumes: the composed application and Playwright browser context.
- Produces: executable security and browser release evidence.

- [ ] **Step 1: Write the failing adversarial cases**

```python
@pytest.mark.parametrize("url", SSRF_CORPUS)
async def test_no_request_leaves_service(client, approved_github_only, url):
    response = await client.post("/api/scans", json={"repo_url": url})
    assert response.status_code in {400, 404, 413, 422}
    assert approved_github_only.requests == []

async def test_artifact_cannot_escape(page, completed_scan):
    frame = page.frame_locator("iframe").first
    assert await frame.locator("body").evaluate("() => !!window.parent.document") is False
    assert await page.locator("iframe").first.get_attribute("sandbox") == "allow-scripts"
```

The browser suite also verifies clipboard success/fallback, rate limiting, contrast, 1440×900 and 390×844 overflow, three tabs, badge, downloads, and zero console errors. The red-team suite uses unique secret canaries and asserts absence across HTTP responses, logs, artifacts, and MCP output.

- [ ] **Step 2: Run the suites and verify failure or missing fixtures**

Run: `python3 -m pytest tests/redteam tests/e2e -v`  
Expected: fails until all attack fixtures and browser selectors are implemented.

- [ ] **Step 3: Complete the adversarial harness without weakening controls**

Add only tests and test support under the owned paths. Do not add production bypasses. If a real defect is found, record the failing test and send the task back to the owning track rather than editing its files from Wave 3.

- [ ] **Step 4: Run the full browser and red-team gate**

Run: `python3 -m pytest tests/redteam -v`  
Run: `python3 -m pytest tests/e2e -v`  
Expected: PASS with zero browser console errors.  
For contrast and overflow, assert computed ratios are `>= 4.5` and `document.documentElement.scrollWidth <= window.innerWidth` at both viewports.

- [ ] **Step 5: Commit**

```bash
git add tests/redteam tests/e2e
git commit -m "test: add security red-team and Playwright release audit"
```

### Task 17: Final verification and Render deployment runbook

**Files:**
- Create: `docs/runbooks/render-deployment.md`, `docs/reviews/v1-final-review.md`
- Test: none; this task collects reproducible command evidence.

**Interfaces:**
- Consumes: all completed source and test artifacts.
- Produces: a reviewer-ready evidence table and deployment runbook.

- [ ] **Step 1: Run the complete local verification set**

Run:

```bash
python3 -m pytest tests -v
python3 -m ruff check .
python3 -m ruff format --check .
render blueprints validate render.yaml
docker compose config
docker compose build
docker compose run --rm web id -u
docker compose run --rm worker vibecheck --version
docker compose run --rm worker vibecheck doctor --json
python3 -m pytest tests/redteam -v
python3 -m pytest tests/e2e -v
```

Expected: every command exits 0; `id -u` is non-zero; the worker lists all seven scanners; the packaged render file has `vibecheck-kv` with `type: keyvalue` and `ipAllowList: []`; Playwright has zero console errors and no overflow at 1440×900 or 390×844.

- [ ] **Step 2: Write the deployment runbook**

Document exact Render Blueprint creation, required `GITHUB_TOKEN` (`public_repo` read), `IP_HASH_SECRET`, HTTPS origins, optional separate `ARTIFACT_ORIGIN`, migration order, health checks, post-deploy MCP smoke, rollback by previous image commit, and the hourly cleanup log check. Include the exact smoke sequence: `server/discover`, `initialize`, `tools/list`, one `tools/call`, oversized body 413, Origin mismatch 403, and GET 405.

- [ ] **Step 3: Write the final review record**

List commands, commit SHA, pass/fail status, skipped environment-specific checks, and any residual risk. Do not mark complete if a command failed or was skipped without a stated environmental blocker.

- [ ] **Step 4: Re-run the release gate after documentation edits**

Run: `python3 -m pytest tests -v && python3 -m ruff check . && render blueprints validate render.yaml`  
Expected: exit 0.

- [ ] **Step 5: Commit**

```bash
git add docs/runbooks/render-deployment.md docs/reviews/v1-final-review.md
git commit -m "docs: record v1 verification and Render deployment runbook"
```

---

## Local Verification Commands

```bash
# Install and static checks
python3 -m pip install -e ".[dev,e2e]"
python3 -m ruff check .
python3 -m ruff format --check .

# Unit, API, worker, MCP, integration, security, and browser suites
python3 -m pytest tests/unit tests/api tests/worker tests/services tests/mcp -v
python3 -m pytest tests/integration tests/redteam -v
python3 -m playwright install --with-deps chromium
python3 -m pytest tests/ui tests/e2e -v

# Full gate
python3 -m pytest tests -v

# Render and Compose validation
render --version
render blueprints validate render.yaml
docker compose config

# Docker build, non-root, and scanner inventory
docker compose build
test "$(docker compose run --rm web id -u)" != "0"
docker compose run --rm worker vibecheck --version
docker compose run --rm worker vibecheck doctor --json

# Disposable dependencies for migration and integration runs
docker compose up -d postgres redis
docker compose run --rm web alembic upgrade head
docker compose down -v
```

The release is complete only when the master directive's seven Definition-of-Done checks pass. No push is part of this plan.
