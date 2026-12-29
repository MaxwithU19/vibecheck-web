# vibecheck-web v1.0 Architecture

**Status:** Frozen for Wave 1 implementation.  
**Binding specification:** [`v1-master-directive.md`](v1-master-directive.md).  
**Product contract:** hosted public-repository scanner for `vibecheck` 2.2+, three-tab visual explorer, README badge, raw exports, and read-only Streamable HTTP MCP.

This document defines the interfaces shared by Waves 1, 2, and 3. Names, types, keys, status codes, limits, and defaults below are frozen. Implementations may change internals but may not change these contracts without changing this document first.

## 1. Goals, non-goals, and invariants

### 1.1 Goals

- Scan an arbitrary public GitHub repository through one canonical server-side path, with no user-supplied network destination.
- Coalesce concurrent requests by repository commit into one bounded worker execution.
- Make completed scans durable in PostgreSQL and horizontally shareable through opaque-origin, sandboxed artifacts.
- Expose deterministic scan, map, brief, and flow-trace data through HTML, raw text, SVG, JSON, SSE, and MCP.
- Remain stateless at the web and worker layers: no local uploads, no persistent disk, no in-memory coordination between replicas.

### 1.2 Non-goals

- No authentication, accounts, teams, billing, private repositories, GitLab, Bitbucket, or arbitrary Git hosts.
- No repository mutation, pull-request creation, issue creation, comments, or automatic upstream remote access.
- No ZIP/archive upload, user file upload, patch application, or repository execution.
- No AI analysis in v1: the hosted service never passes `--ai`; a repository cannot enable it.
- No JavaScript framework or client build pipeline. Templates are Jinja2 and browser code is vanilla ES modules.
- No externally hosted CSS, JavaScript, images, fonts, or analytics.
- No durable Redis requirement. Redis is a cache, stream broker, lock, rate counter, and ephemeral event log only.

### 1.3 Non-negotiable invariants

1. Every clone target is constructed from a validated `RepoRef`; no redirect, userinfo, custom port, query, fragment, non-GitHub host, raw IP, or path traversal is accepted.
2. GitHub preflight happens before enqueue; cached metadata cannot outlive its 300-second TTL, and a cache entry is written only after a complete public-repo check.
3. Every clone starts in a fresh `mkdtemp` directory and is destroyed in `finally`; timeout and cancellation kill the whole process group.
4. Worker processes receive an allowlisted environment only. `DATABASE_URL`, `REDIS_URL`, `GITHUB_TOKEN`, proxy variables, and all other parent variables are absent.
5. `vibecheck` always runs without `--ai`, with `--offline` when configured, and uses the fixed output directory outside the checkout.
6. Presigned URLs, session cookies, and `Mcp-Session-Id` do not exist. Public artifacts are addressed by immutable `owner/repo/sha`.
7. Artifact HTML is never embedded without `sandbox="allow-scripts"`; `allow-same-origin`, `allow-top-navigation`, `allow-popups`, `allow-forms`, and `allow-modals` are never granted.
8. PostgreSQL is the source of truth for job identity and completed artifacts. Redis loss may force a retry but cannot lose a completed Postgres artifact or create unlimited duplicate active jobs.
9. All externally visible strings are escaped at their output boundary. Logs, error messages, MCP errors, and stored exception text never include connection strings, tokens, child environments, local temp paths, or scanner stderr.
10. Every serialized MCP tool result is at most 32,000 characters and explicitly reports `incomplete=true` when information was removed.

## 2. Threat model and controls

| Threat | Attack path | Required control |
| --- | --- | --- |
| SSRF | Submit an internal URL, redirect, IPv4/IPv6 literal, alternate host, or encoded path | Only exact `https://github.com/{owner}/{repo}` is parsed. Host comparison is lexical, no DNS lookups occur on user input, redirects are disabled in GitHub clients and clone, and no URL is ever derived from scanner output. |
| DNS rebinding | A local resolver changes `github.com` to a private address between validation and connection | Connections use only the fixed `github.com`/`api.github.com` origins with TLS SNI and certificate verification. Resolved addresses must be globally routable immediately before GitHub API use; private/loopback/link-local/multicast answers fail closed. Git TLS prevents a rebinding host from impersonating GitHub. Proxy environment variables are absent. |
| Git hooks and config injection | A repository ships hooks, LFS filters, fsmonitor, symlinks, submodules, or local config | Clone uses command-line overrides `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, disabled LFS filters, and `http.followRedirects=false`. Submodules are never initialized. |
| Zip/pack decompression bomb | A large or highly compressed Git object expands beyond memory/disk | Git metadata `size` is capped by `MAX_REPO_KB`; checkout size is sampled while cloning and capped by `MAX_WORKTREE_KB`; child `RLIMIT_FSIZE`, `RLIMIT_AS`, and total 60-second deadline apply. Archives are never extracted by the service. Gzip artifact bodies are bounded before storage and checked before inflation by byte size and expansion ratio. |
| Secret leakage | Server credentials inherited by child, echoed in an error, or included in logs | Child env is built from an allowlist. Configured secret values are scrubbed from logs and rejected if found in generated text artifacts. Error responses use stable codes and fixed messages. GitHub redirects are disabled so `Authorization` is never replayed. |
| Stored/reflected XSS | Repository names, findings, source snippets, or generated HTML execute in the primary origin | Primary templates autoescape and use `textContent`; primary CSP blocks inline code. Generated HTML is served only in an opaque-origin sandbox and carries a restrictive CSP. Mermaid and raw text never use an HTML content type. |
| Iframe escape | A hostile artifact tries to remove its sandbox, navigate the parent, open a popup, submit forms, or read parent storage | The parent attribute is exactly `sandbox="allow-scripts"`. The iframe has no `allow-same-origin`, `allow-top-navigation*`, `allow-popups`, or `allow-forms`. CSP `frame-ancestors` is the single `PRIMARY_ORIGIN`; artifact responses set no cookies and block network fetches. |
| Coalescing race / duplicate work | Two requests create two jobs for one commit | Redis `SET NX` chooses one owner; PostgreSQL partial unique index permits only one `queued|running` row for `(owner, repo, sha)`. Losing workers reconcile to the winning job. |
| Resource exhaustion | Many fresh repositories, huge JSON, slow clients, or MCP floods | Per-IP sliding windows, 64 KB MCP body cap, output caps, request timeouts, process limits, 20-second clone timeout, 60-second job timeout, and bounded stream trim. |
| Event spoofing / replay | A client receives another job's data or misses events | Job IDs are random UUIDv4. SSE channels are keyed by verified job ID. Events are persisted before publish, sequence numbers are monotonic, and reconnect uses `Last-Event-ID` with deduplication. |

## 3. Components and data flow

```mermaid
flowchart LR
    B[Browser] --> P[FastAPI pages and APIs]
    M[MCP client] --> P
    P --> G[GitHub preflight client]
    G --> GH[(GitHub REST API)]
    P --> R[(Render Key Value / Redis)]
    P --> DB[(Render Postgres)]
    P --> Q[Taskiq Redis stream]
    Q --> W[Worker]
    W --> X[SubprocessScanExecutor]
    X --> VC[vibecheck 2.2+ CLI]
    W --> DB
    W --> R
    P --> S[ArtifactStore]
    S --> DB
    W --> S
    P --> SSE[SSE relay]
    SSE --> R
```

Components:

- **Web (`app/main.py`):** request validation, GitHub preflight/cache, rate limiting, scan intake, pages, raw output, badge, MCP, artifact delivery, SSE relay.
- **Scan intake (`app/services/scan_intake.py`):** deterministic cache check, lock acquisition, rate accounting, job persistence, and Taskiq enqueue. Both web and MCP use it.
- **Queue (`app/queue/taskiq.py`):** Taskiq `RedisStreamBroker` adapter implementing the frozen `ScanQueue` protocol.
- **Worker (`app/worker/`):** consumes one scan message, runs the executor, writes artifacts, updates `repo_latest`, and publishes job events. It never serves HTTP.
- **Artifact store (`app/artifacts/`):** compressed PostgreSQL storage or an in-memory test implementation behind one Protocol.
- **SSE (`app/sse.py`):** replay-first event stream backed by `job:state:{job_id}` and `sse:job:{job_id}`.
- **Cleanup (`app/cleanup.py`):** hourly TTL purge and five-minute orphan reaper used by Render Cron and tests.

### 3.1 URL intake → scan result lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant W as Web
    participant R as Redis
    participant D as Postgres
    participant Q as Taskiq stream
    participant K as Worker
    participant V as vibecheck CLI
    C->>W: POST /api/scans or GET /{owner}/{repo}
    W->>R: GET repo:meta:{owner}:{repo}
    alt metadata cache miss
      W->>W: GitHub public preflight + default-branch SHA
      W->>R: SET repo:meta... EX 300
    end
    W->>D: lookup latest completed artifact for exact SHA
    alt exact-SHA artifact exists
      W-->>C: 302 viewer or 200 complete
    else active lock exists
      W-->>C: coalesced job
    else fresh
      W->>R: sliding-window rate decision
      W->>R: SET lock:scan:{owner}:{repo}:{sha} NX EX 180
      W->>D: INSERT scan_jobs queued
      W->>Q: enqueue job_id + pinned RepoRef
      W->>R: write preflight event + PUBLISH
      W-->>C: job_id / progress page
    end
    Q->>K: consume message
    K->>R: renew lock; state=running
    K->>V: clone, scan, map, brief
    V-->>K: nine bounded artifact files
    K->>D: transaction: artifacts + repo_latest + complete
    K->>R: persist complete event, publish, release lock
    C->>W: GET /api/jobs/{id}/events
    W->>R: replay state, subscribe, relay events
```

The executor verifies `git rev-parse HEAD` equals the pinned 40-character SHA after clone. A changed default branch is a terminal `REPO_SHA_CHANGED` job failure; it is never silently scanned under a different revision.

### 3.2 SSE lifecycle

1. Event producers call `JobEventPublisher.publish(event)`.
2. The publisher reads the latest `job:state:{job_id}`, assigns `seq = previous_seq + 1`, appends the event (retaining the last 64), writes the JSON state atomically, then publishes the same JSON to `sse:job:{job_id}`.
3. The SSE route subscribes first, reads the state snapshot second, emits retained events with `seq > last_id`, then relays new messages and drops any duplicate `seq`. This ordering cannot lose an event.
4. An SSE frame is `id: <seq>`, `event: <event>`, and one `data:` line containing the complete `JobEvent` JSON.
5. A 15-second comment heartbeat is sent while waiting. Terminal `complete` or `failed` closes after flushing. Reconnects with `Last-Event-ID` replay all newer retained events; if the event log expired, the route emits the current state event and closes when terminal.

### 3.3 Badge lifecycle

`GET /badge/{owner}/{repo}.svg` resolves the newest non-expired `repo_latest` row. If there is no scan or the latest row expired, it renders the fixed slate `no scan` badge. It renders a deterministic SVG from `RepoSummary.verdict` and severity counts, computes an ETag from the final SVG bytes, returns 304 on a matching `If-None-Match`, and otherwise serves the SVG with a five-minute public cache. No badge request creates a scan or calls GitHub.

### 3.4 Raw lifecycle

`.md` and `.mmd` resolve the newest completed scan through `repo_latest`. Missing scans return 404. `.md` returns the saved prompt bundle followed by a separator and the saved brief Markdown. `.mmd` returns the saved Mermaid after a second sanitization pass. Neither endpoint performs rendering or exposes an arbitrary filesystem path.

### 3.5 MCP lifecycle

`POST /mcp` validates the origin, content type, 64 KB body, JSON-RPC shape, rate limit, and method. `tools/call` resolves the repository through the same preflight/cache/intake path as web, waits up to 45 seconds for completion, and otherwise returns a structured `in_progress` result. Completed data is loaded from `scan_artifacts`, projected to the requested tool shape, deterministically trimmed to 32,000 characters, and returned with no session state.

## 4. Frozen Pydantic contract

All models live in `app/models.py`, use Pydantic v2, and set `extra="forbid"`. Datetimes are timezone-aware UTC. JSON encodes datetimes as RFC 3339 with `Z`.

```python
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, field_validator

class ArtifactKind(StrEnum):
    REPORT_HTML = "report.html"
    MAP_HTML = "map.html"
    BRIEF_HTML = "brief.html"
    SCAN_JSON = "scan.json"
    MAP_JSON = "map.json"
    BRIEF_JSON = "brief.json"
    PROMPT_MD = "prompt.md"
    BRIEF_MD = "brief.md"
    MAP_MMD = "map.mmd"

class ScanStage(StrEnum):
    PREFLIGHT = "preflight"
    CLONING = "cloning"
    SCANNING = "scanning"
    MAPPING = "mapping"
    BRIEFING = "briefing"
    SAVING = "saving"
    COMPLETE = "complete"
    FAILED = "failed"

class ScanJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"
    EXPIRED = "expired"

class ReadinessVerdict(StrEnum):
    READY = "ready"
    FIX_BEFORE_LAUNCH = "fix_before_launch"
    DO_NOT_DEPLOY = "do_not_deploy"
    UNKNOWN = "unknown"

class RepoRef(BaseModel):
    model_config = ConfigDict(frozen=True)
    owner: str = Field(pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
    name: str = Field(pattern=r"^[A-Za-z0-9._-]{1,100}$")
    repo_id: int = Field(gt=0)
    default_branch: str = Field(min_length=1, max_length=255)
    sha: str = Field(pattern=r"^[0-9a-f]{40}$")

    @field_validator("name")
    @classmethod
    def reject_dot_repository(cls, value: str) -> str:
        if value in {".", ".."}:
            raise ValueError("repository name may not be a dot segment")
        return value

    @field_validator("default_branch")
    @classmethod
    def reject_unsafe_branch(cls, value: str) -> str:
        if ".." in value or any(ord(char) < 32 for char in value):
            raise ValueError("unsafe default branch")
        return value

    @property
    def short_sha(self) -> str: ...       # self.sha[:7]
    @property
    def canonical_url(self) -> str: ...   # f"https://github.com/{self.owner}/{self.name}"

class SeverityCounts(BaseModel):
    fix_now: int = Field(ge=0)
    fix_soon: int = Field(ge=0)
    minor: int = Field(ge=0)

class LensScores(BaseModel):
    reliability: int = Field(ge=0, le=100)
    boundaries: int = Field(ge=0, le=100)
    architecture: int = Field(ge=0, le=100)
    ops: int = Field(ge=0, le=100)

class RepoSummary(BaseModel):
    owner: str
    repo: str
    sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    short_sha: str = Field(pattern=r"^[0-9a-f]{7}$")
    schema_versions: dict[Literal["scan", "map", "brief"], str]
    generated_at: datetime
    verdict: ReadinessVerdict
    readiness_label: str
    finding_count: int = Field(ge=0)
    severity_counts: SeverityCounts
    lens_scores: LensScores
    artifact_kinds: list[ArtifactKind]
    incomplete: bool
    warnings: list[str]

class ScanJob(BaseModel):
    job_id: UUID
    repo: RepoRef
    status: ScanJobStatus
    offline: bool
    attempts: int = Field(ge=1)
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    heartbeat_at: datetime | None = None
    expires_at: datetime
    error_code: str | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=500)

class ExecutionRequest(BaseModel):
    model_config = ConfigDict(frozen=True)
    job_id: UUID
    repo: RepoRef
    offline: bool
    lock_key: str
    deadline_seconds: int = Field(default=60, ge=1, le=60)

class ExecutionResult(BaseModel):
    job_id: UUID
    status: Literal[ScanJobStatus.COMPLETE, ScanJobStatus.FAILED]
    repo: RepoRef
    artifacts: dict[ArtifactKind, bytes] = Field(default_factory=dict)
    summary: RepoSummary | None = None
    duration_ms: int = Field(ge=0)
    error_code: str | None = None
    error_message: str | None = None

class ScanBundle(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    job_id: UUID
    repo: RepoRef
    artifacts: dict[ArtifactKind, bytes]
    summary: RepoSummary

class ArtifactPayload(BaseModel):
    model_config = ConfigDict(frozen=True)
    kind: ArtifactKind
    body: bytes
    media_type: str
    etag: str
    job_id: UUID
    expires_at: datetime

class JobEvent(BaseModel):
    event: ScanStage
    data: dict[str, Any]
    seq: int = Field(ge=1)
    ts: datetime

class JobState(BaseModel):
    job_id: UUID
    status: ScanJobStatus
    seq: int = Field(ge=0)
    events: list[JobEvent] = Field(max_length=64)
    updated_at: datetime

class ScanQueueMessage(BaseModel):
    job_id: UUID
    request: ExecutionRequest

class ScanIntakeResult(BaseModel):
    disposition: Literal["cached", "coalesced", "queued"]
    job: ScanJob
    result_url: str

class McpTextContent(BaseModel):
    type: Literal["text"] = "text"
    text: str

class McpToolResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    content: list[McpTextContent]
    structured_content: dict[str, Any] | None = Field(default=None, alias="structuredContent")
    is_error: bool = Field(default=False, alias="isError")
```

Additional frozen field rules:

- `RepoSummary.schema_versions` always contains exactly `scan="2.0"`, `map="2.1"`, and `brief="2.2"`.
- `RepoSummary.readiness_label` is one of `READY TO SHIP`, `FIX BEFORE LAUNCH`, `DO NOT DEPLOY — CRITICAL LEAKS`, or `UNKNOWN`.
- `repo_latest.summary` is the JSON serialization of `RepoSummary`.
- A successful `ScanBundle` contains exactly all nine `ArtifactKind` values.
- `JobEvent.data` keys are stage-specific and never contain a local path, full stderr, URL credentials, or process environment.
- A failed `ExecutionResult` has no artifacts or summary; error text is a fixed redacted message, not raw exception text.
- `McpToolResult.content` has exactly one text block. Its text and the canonical JSON serialization of `structuredContent` are identical. Tool-level validation/operational failures use `isError=true`; JSON-RPC protocol failures use `error`.

## 5. PostgreSQL schema

The migration is `app/migrations/versions/0001_initial.py`; application code generates `job_id` with `uuid.uuid4()`. PostgreSQL has `timezone` enabled by the Render-managed database.

```sql
CREATE TABLE scan_jobs (
    job_id uuid PRIMARY KEY,
    owner text NOT NULL CHECK (owner ~ '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'),
    repo text NOT NULL CHECK (repo ~ '^[A-Za-z0-9._-]{1,100}$'),
    repo_id bigint NOT NULL CHECK (repo_id > 0),
    default_branch text NOT NULL CHECK (char_length(default_branch) BETWEEN 1 AND 255),
    sha char(40) NOT NULL CHECK (sha ~ '^[0-9a-f]{40}$'),
    source_url text NOT NULL,
    status text NOT NULL CHECK (status IN ('queued','running','complete','failed','expired')),
    offline boolean NOT NULL,
    attempts integer NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    error_code text CHECK (error_code IS NULL OR char_length(error_code) <= 64),
    error_message text CHECK (error_message IS NULL OR char_length(error_message) <= 500),
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    heartbeat_at timestamptz,
    expires_at timestamptz NOT NULL
);

CREATE INDEX scan_jobs_repo_sha_created_idx
    ON scan_jobs (owner, repo, sha, created_at DESC);
CREATE INDEX scan_jobs_status_heartbeat_idx
    ON scan_jobs (status, heartbeat_at) WHERE status = 'running';
CREATE INDEX scan_jobs_expires_at_idx ON scan_jobs (expires_at);
CREATE UNIQUE INDEX scan_jobs_one_active_sha_uidx
    ON scan_jobs (owner, repo, sha) WHERE status IN ('queued','running');

CREATE TABLE scan_artifacts (
    job_id uuid NOT NULL REFERENCES scan_jobs(job_id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN (
        'report.html','map.html','brief.html','scan.json','map.json',
        'brief.json','prompt.md','brief.md','map.mmd'
    )),
    body_gzip bytea NOT NULL,
    media_type text NOT NULL,
    byte_size bigint NOT NULL CHECK (byte_size BETWEEN 1 AND 8388608),
    gzip_size bigint NOT NULL CHECK (gzip_size BETWEEN 1 AND 8388608),
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (job_id, kind)
);
CREATE INDEX scan_artifacts_expires_at_idx ON scan_artifacts (expires_at);

CREATE TABLE repo_latest (
    owner text NOT NULL,
    repo text NOT NULL,
    job_id uuid NOT NULL REFERENCES scan_jobs(job_id) ON DELETE CASCADE,
    sha char(40) NOT NULL CHECK (sha ~ '^[0-9a-f]{40}$'),
    summary jsonb NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (owner, repo)
);
CREATE INDEX repo_latest_sha_idx ON repo_latest (sha);
CREATE INDEX repo_latest_expires_at_idx ON repo_latest (expires_at);
```

Write behavior:

- An active job insert relies on `scan_jobs_one_active_sha_uidx`; a unique violation is resolved by reading the existing active job, not by exposing a 500.
- Completed artifact writes and `repo_latest` upsert are one transaction. `repo_latest` changes only when `excluded.updated_at > repo_latest.updated_at`.
- Artifact insert order is the enum order in section 4. Every row's `sha256` is the SHA-256 of the uncompressed bytes.
- Cleanup first marks running jobs with `heartbeat_at < now - interval '5 minutes'` as failed (`WORKER_LOST`), then deletes rows with `expires_at < now`; foreign keys cascade artifacts and latest rows.

## 6. Redis key, TTL, and Pub/Sub contract

The required lock key is exactly `lock:scan:{owner}:{repo}:{sha}`. Other keys are frozen as follows.

| Purpose | Key / channel | Type | Value | TTL / policy |
| --- | --- | --- | --- | --- |
| Taskiq stream | `taskiq:stream:vibecheck:scan` | Redis Stream | Taskiq message containing `ScanQueueMessage` | Trim approximately to 10,000 entries; dead-letter `taskiq:stream:vibecheck:dead` to 1,000 |
| Worker group | `taskiq:group:vibecheck-worker` | Stream consumer group | Taskiq-managed | Durable while stream exists |
| Scan coalescing lock | `lock:scan:{owner}:{repo}:{sha}` | String | Winning `job_id` | `SET NX EX 180`; renewed after each stage; compare-and-delete release |
| Fresh-scan rate window | `rate:scan:{ip_hash}` | Sorted set | Score=Unix ms, member=`uuid4` | 3,600 s window, TTL 3,600 s; atomic Lua check-and-add |
| MCP rate window | `rate:mcp:{ip_hash}` | Sorted set | Score=Unix ms, member=`uuid4` | 60 s window, TTL 60 s; atomic Lua check-and-add |
| GitHub metadata cache | `repo:meta:{owner}:{repo}` | String JSON | `{"repo": RepoRef, "checked_at": RFC3339}` | `EX 300`; successful checks only |
| Job state and replay log | `job:state:{job_id}` | String JSON | `JobState` with the last 64 events | `EX ARTIFACT_TTL_SECONDS` |
| SSE channel | `sse:job:{job_id}` | Pub/Sub channel | One complete `JobEvent` JSON object | Ephemeral |
| Idle stream marker | `queue:inflight:{job_id}` | String | Worker ID | `EX 70`; renewed every 20 s while executing |

Lock semantics:

- Acquire is `SET key job_id NX EX 180`.
- If acquisition fails, read the value and resolve it to the active `ScanJob`; if the row is not visible yet, retry three times at 50 ms before returning a temporary conflict.
- Renew is Lua: extend expiry only if the stored value still equals this `job_id`.
- Release is Lua: delete only if the stored value still equals this `job_id`.
- A lock is never treated as proof that an artifact exists. PostgreSQL remains authoritative.

Rate semantics:

- `ip_hash` is lowercase hex HMAC-SHA-256 of the client IP using `IP_HASH_SECRET`; raw IP addresses are never stored.
- Trusted proxy handling uses exactly `TRUSTED_PROXY_HOPS=1`: take the rightmost untrusted hop from a well-formed `X-Forwarded-For`; otherwise use the socket peer.
- A request is allowed when the count in the window is below the configured maximum. On denial return `429` with `Retry-After: <ceil seconds>` and a JSON error body.

Taskiq configuration uses `RedisStreamBroker` and task name `vibecheck.scan.execute`. One message maps to one `ExecutionRequest`. Taskiq may create library-internal auxiliary keys; those do not form part of the application contract.

## 7. `ArtifactStore` contract

`app/artifacts/base.py` defines:

```python
from datetime import datetime
from typing import Protocol

class ArtifactStore(Protocol):
    async def put_bundle(self, job: ScanJob, bundle: ScanBundle) -> None: ...
    async def get_artifact(
        self,
        owner: str,
        repo: str,
        sha: str,
        kind: ArtifactKind,
    ) -> ArtifactPayload | None: ...
    async def get_latest_summary(self, owner: str, repo: str) -> RepoSummary | None: ...
    async def purge_expired(self, now: datetime) -> PurgeResult: ...
```

`PurgeResult` is a frozen dataclass with integer `jobs_deleted`, `artifacts_deleted`, and `latest_deleted`.

`PostgresArtifactStore`:

- Compresses each body with `gzip.compress(body, compresslevel=6, mtime=0)`.
- Rejects any body above `MAX_ARTIFACT_BYTES=8,388,608`, any bundle above `MAX_BUNDLE_BYTES=33,554,432`, or a gzip expansion ratio above `100:1` when reading.
- Verifies all nine artifact kinds and matching media types before starting the transaction.
- Inserts artifacts, updates the job to `complete`, and upserts `repo_latest` in one transaction.
- Resolves reads to the newest non-expired completed job matching exact `(owner, repo, sha)`.
- Returns bytes only after size, checksum, gzip, and ratio validation.

`MemoryArtifactStore`:

- Has the same validation and latest-selection behavior.
- Copies bytes on write/read so callers cannot mutate stored content.
- Uses an injected clock for deterministic expiry tests.
- Is never selected in production.

`cleanup.py` calls `purge_expired(now)` after reaping running jobs older than five minutes by heartbeat. It is idempotent and safe to run concurrently.

## 8. `ScanExecutor` contract

`app/executor/base.py` defines:

```python
ProgressCallback = Callable[[ScanStage, dict[str, Any]], Awaitable[None]]

class ScanExecutor(Protocol):
    async def execute_scan(
        self,
        req: ExecutionRequest,
        progress_cb: ProgressCallback,
    ) -> ExecutionResult: ...
```

`SubprocessScanExecutor` behavior is frozen:

1. Create a unique mode-0700 root with `tempfile.mkdtemp(prefix="vibecheck-scan-")`; create mode-0700 `repo`, `out`, and `home` children. The checkout and outputs are siblings, never nested.
2. Build the child environment from this allowlist only: `PATH=/usr/local/bin:/usr/bin:/bin`, `HOME=<root>/home`, `TMPDIR=<root>/out`, `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_LFS_SKIP_SMUDGE=1`, `PYTHONDONTWRITEBYTECODE=1`, and when offline `VIBECHECK_OFFLINE=1`. No parent environment is inherited.
3. Run clone with a 20-second timeout:
   `git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.symlinks=false -c protocol.file.allow=never -c protocol.ext.allow=never -c submodule.recurse=false -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false -c http.followRedirects=false clone --depth 1 --single-branch --no-tags https://github.com/{owner}/{name}.git {root}/repo`
4. Verify `git -C {root}/repo rev-parse HEAD` equals `req.repo.sha`. A mismatch returns `REPO_SHA_CHANGED`.
5. Execute the following as separate subprocesses, stopping when the shared 60-second deadline is reached. Offline runs include `--offline`; no invocation ever includes `--ai`, `--open`, `--interactive`, or a user-controlled flag.

```text
vibecheck scan  {root}/repo --offline --lens all --json {root}/out/scan.json --out {root}/out/report.html --prompt-bundle {root}/out/prompt.md --no-cache
vibecheck map   {root}/repo --offline --json {root}/out/map.json --out {root}/out/map.html --mermaid {root}/out/map.mmd --detail clustered --no-cache
vibecheck brief {root}/repo --offline --mode overview --json {root}/out/brief.json --out {root}/out/brief.html --markdown {root}/out/brief.md --max-questions 12 --no-cache
```

Remove `--offline` only when `req.offline` is false. `vibecheck` must be version 2.2.1 or newer and below 3.0. JSON outputs must declare schema versions `2.0`, `2.1`, and `2.2`; any other version fails with `SCHEMA_VERSION_MISMATCH`.

Process controls:

- Launch each subprocess in a new session; kill its entire process group on timeout, cancellation, or size breach.
- Use `RLIMIT_CPU=60`, `RLIMIT_AS=1 GiB`, `RLIMIT_FSIZE=256 MiB`, `RLIMIT_NOFILE=256`, `RLIMIT_CORE=0`, and `RLIMIT_NPROC=64`.
- Capture at most 256 KiB of stdout/stderr per process in bounded buffers. Never include it verbatim in results.
- Sample checkout size every 250 ms; terminate at `MAX_WORKTREE_KB=262,144` (256 MiB).
- Read each declared output only after it is a regular file inside `out`, is at most 8 MiB, and has not changed while being read.
- Parse and validate all three JSON documents before creating the bundle.
- Redact configured server secret values from text outputs; reject the entire execution with `OUTPUT_LEAK_GUARD` if a configured secret appears.
- Remove the whole temporary root in `finally`, including on cancellation. No path is retained in logs or models.

Stable executor failure codes are `INVALID_ARTIFACT`, `SCHEMA_VERSION_MISMATCH`, `CLONE_TIMEOUT`, `CLONE_FAILED`, `REPO_SHA_CHANGED`, `CHECKOUT_TOO_LARGE`, `SCAN_TIMEOUT`, `OUTPUT_LEAK_GUARD`, `SCAN_FAILED`, and `CANCELLED`.

## 9. HTTP route contract

All HTML and API responses set `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`. Interactive pages set `Cache-Control: no-store`. Server headers report only `vibecheck-web`. Reserved first path segments are `api`, `r`, `badge`, `mcp`, `healthz`, `readyz`, `static`, `docs`, `redoc`, `openapi.json`, `jobs`, `artifacts`, and `favicon.ico`.

| Method | Path | Success | Failure / validation | Important headers |
| --- | --- | --- | --- | --- |
| `GET` | `/` | `200 text/html` landing with URL form, three demo repos, trust strip | — | primary CSP; `no-store` |
| `POST` | `/api/scans` | `202` fresh/coalesced job; `200` cached job; body `{job_id,status,result_url,events_url}` | `400` invalid JSON/URL/repo, private, missing, or empty, `413` body or repo too large, `429`, `502` GitHub failure, `503` dependency unavailable | `Content-Type: application/json`, `Cache-Control: no-store`, fresh/coalesced `Location: /jobs/{id}` |
| `GET` | `/{owner}/{repo}` | `302` to `/r/{owner}/{repo}/{short_sha}` when equal-SHA artifact exists; `303` to `/jobs/{job_id}` for coalesced or newly queued job | `400` invalid, private, missing, or empty; `429`, `413` oversized, `502`/`503` | `Location`; `no-store` |
| `GET` | `/jobs/{job_id}` | `200` progress HTML while queued/running/failed; `303` viewer when complete | `404` UUID unknown or malformed | primary CSP; `no-store` |
| `GET` | `/api/jobs/{job_id}/events` | `200 text/event-stream` replay + live events; closes after terminal event | `404` unknown, `406` if Accept excludes `text/event-stream` | `Cache-Control: no-cache`, `Connection: keep-alive`, `X-Accel-Buffering: no` |
| `GET` | `/r/{owner}/{repo}/{short_sha}` | `200` viewer HTML | `400` invalid SHA, `404` no completed scan, `410` artifacts expired | primary CSP; `no-store` |
| `GET` | `/artifacts/{owner}/{repo}/{short_sha}/{kind}` | `200` artifact bytes; `304` on matching ETag | `400` invalid kind, `404`, `410` | artifact CSP, ETag, `Cache-Control: public, max-age=300` |
| `GET` | `/{owner}/{repo}.md` | `200 text/markdown; charset=utf-8` prompt + brief | `400`, `404`, `410` | `Content-Disposition: inline`, `no-store` |
| `GET` | `/{owner}/{repo}.mmd` | `200 text/plain; charset=utf-8` sanitized Mermaid | `400`, `404`, `410` | `Content-Disposition: inline; filename="<owner>-<repo>.mmd"`, `no-store` |
| `GET` | `/api/r/{owner}/{repo}/{short_sha}/summary.json` | `200 application/json` serialized `RepoSummary`; `304` on ETag | `400`, `404`, `410` | ETag, `Cache-Control: public, max-age=300` |
| `GET` | `/badge/{owner}/{repo}.svg` | `200 image/svg+xml; charset=utf-8`; slate `no scan` when absent; `304` on ETag | `400` invalid style/repo | `Cache-Control: public, max-age=300`, ETag |
| `POST` | `/mcp` | `200 application/json` JSON-RPC result/error; `202` notification | `400` malformed transport JSON, `403` bad Origin, `405` wrong method, `413` >64 KiB, `415` bad media type, `406` unacceptable Accept, `429` rate limit | `no-store`; optional exact-origin CORS |
| `OPTIONS` | `/mcp` | `204` for an allowed explicit Origin | `403` missing/disallowed origin | `Access-Control-Allow-Origin`, `Vary: Origin`, `Access-Control-Allow-Methods: POST, OPTIONS` |
| `GET`, `DELETE` | `/mcp` | — | `405` with `Allow: POST, OPTIONS` | `no-store` |
| `GET` | `/healthz` | `200 {"status":"ok"}` | — | `no-store` |
| `GET` | `/readyz` | `200 {"status":"ready","postgres":"ok","redis":"ok"}` | `503` with `status="not_ready"` and failed component names | `no-store` |
| `GET` | `/static/{path}` | `200` bundled static file | `404` | primary CSP; `Cache-Control: public, max-age=3600` |

Route resolution order is fixed: static/health/API/jobs/artifacts/badge/MCP routes, `/{owner}/{repo}.md`, `/{owner}/{repo}.mmd`, `/r/...`, then `/{owner}/{repo}`. Reserved owner names return 404 rather than reaching the catch-all. Private and missing repositories use the same `400 REPO_UNAVAILABLE` response so the service does not expose repository visibility.

The viewer header contains `owner/repo@short_sha`, the readiness pill, finding count, four lens badges, scan timestamp, and exactly these actions: copy share link, copy prompt bundle, download `.mmd`, copy badge Markdown, and re-scan.

### 9.1 Shared error body

Non-MCP JSON errors are:

```json
{"error":{"code":"REPO_TOO_LARGE","message":"Repository exceeds the 100000 KB limit."}}
```

`message` is fixed and redacted. Codes are stable uppercase snake case. HTML routes render the same code/message in the normal template.

## 10. SSE wire contract

Each frame uses this exact shape and ordering:

```text
id: 4
event: mapping
data: {"event":"mapping","data":{"artifact":"map"},"seq":4,"ts":"2026-12-29T12:00:04Z"}

```

- `event` and `data.event` are equal and belong to `ScanStage`.
- `seq` is positive, monotonic per job, starts at 1, and never resets on reconnect.
- `data` is a JSON object; the stage event never includes raw exception text.
- `Last-Event-ID` is parsed as a non-negative integer. Missing means 0. Invalid means 0.
- Replay sends retained events in ascending sequence order with `seq > last_id`. Live events are deduplicated by sequence.
- Terminal event data is `{"result_url":"/r/{owner}/{repo}/{short_sha}","summary_url":"/api/r/.../summary.json","artifact_kinds":[...]}` for `complete`, and `{"code":"...","message":"...","retryable":false}` for `failed`.
- Heartbeats are comments (`: keepalive`) and do not increment sequence.

## 11. Streamable HTTP MCP contract

`POST /mcp` implements stateless Streamable HTTP JSON-RPC over `application/json`. It never emits an SSE upgrade, session cookie, or `Mcp-Session-Id`.

### 11.1 Transport policy

- `Content-Type` media type must be exactly `application/json`; parameters are allowed. Otherwise 415.
- `Accept`, when present, must match `application/json` or `text/event-stream`; responses are always `application/json`. A value accepting neither is 406.
- Body limit is 65,536 bytes based on both `Content-Length` and bytes actually read. Oversize is 413.
- JSON-RPC batches are rejected with 400 and a `-32600` error.
- Missing/invalid `jsonrpc`, method, id, or params follows JSON-RPC 2.0. Requests without `id` are notifications and return 202 with an empty body.
- `Origin` may be absent. If present, its normalized ASCII scheme+host+port must exactly equal one comma-separated entry in `MCP_ALLOWED_ORIGINS`; no wildcard, suffix, path, or trailing slash is accepted. Mismatch is 403.
- Allowed browser responses set `Access-Control-Allow-Origin: <request-origin>`, `Vary: Origin`, and no `Access-Control-Allow-Credentials`.
- The limiter uses `rate:mcp:{ip_hash}` with `MCP_RATE_LIMIT_PER_MINUTE`. Denial is 429 with `Retry-After`.

### 11.2 JSON-RPC methods

Supported versions are `2025-06-18` for `initialize` and `2026-07-28` for `server/discover`.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"example","version":"1.0"}}}
```

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"vibecheck-web","version":"1.0.0"},"instructions":"Scan public GitHub repositories with VibeCheck. Results are read-only and bounded to 32000 characters."}}
```

`initialize` rejects any requested version other than `2025-06-18` with `-32602`. `notifications/initialized` and `ping` are supported; `ping` returns `{}`.

```json
{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{}}
```

```json
{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2026-07-28","supportedProtocolVersions":["2025-06-18","2026-07-28"],"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"vibecheck-web","version":"1.0.0"},"instructions":"Scan public GitHub repositories with VibeCheck. Results are read-only and bounded to 32000 characters."}}
```

`server/discover` requires no prior `initialize`, accepts no params other than `{}`, and is equivalent to capability discovery for 2026-07-28 clients. `tools/list` returns the four tool definitions in the next section. `tools/call` validates `name` and `arguments`; unknown tool or schema-invalid arguments are `isError=true` tool results, not protocol errors.

JSON-RPC error codes are fixed:

- `-32700` parse error
- `-32600` invalid request or batch
- `-32601` method not found
- `-32602` invalid params, unsupported initialize version, or malformed `server/discover`
- `-32603` internal error

### 11.3 Tool schemas

Every schema sets `additionalProperties: false`.

```json
{
  "name": "vibecheck_web_scan",
  "description": "Scan a public GitHub repository for security, quality, and readiness findings.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
      "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
      "min_severity": {"type": ["string", "null"], "enum": [null, "fix_now", "fix_soon", "minor"], "default": null},
      "summary_only": {"type": "boolean", "default": false}
    },
    "required": ["repo_url"],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "vibecheck_web_map",
  "description": "Return a bounded architecture graph for a public GitHub repository.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
      "detail": {"type": "string", "enum": ["clustered", "full"], "default": "clustered"},
      "max_nodes": {"type": "integer", "minimum": 1, "maximum": 200, "default": 60}
    },
    "required": ["repo_url"],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "vibecheck_web_brief",
  "description": "Return a deterministic engineering brief for a public GitHub repository.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
      "mode": {"type": "string", "enum": ["overview", "interview", "review"], "default": "overview"},
      "max_questions": {"type": "integer", "minimum": 1, "maximum": 30, "default": 10}
    },
    "required": ["repo_url"],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "vibecheck_web_trace_flow",
  "description": "Trace one graph node, file, route, or label in a public repository.",
  "inputSchema": {
    "type": "object",
    "properties": {
      "repo_url": {"type": "string", "minLength": 25, "maxLength": 256},
      "target": {"type": "string", "minLength": 1, "maxLength": 512}
    },
    "required": ["repo_url", "target"],
    "additionalProperties": false
  }
}
```

### 11.4 Tool results and 32,000-character budget

Successful tool output is canonical JSON into one `McpToolResult` text block. `structuredContent` is the same object. The complete JSON for one call must satisfy `len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"))) <= 32000`.

Completed results use:

```json
{"schema_version":"1.0","state":"complete","repo":{"owner":"owner","repo":"repo","sha":"<40 hex>","short_sha":"<7 hex>"},"job_id":"<uuid>","result_url":"/r/owner/repo/sha7","data":{},"truncated":false,"incomplete":false}
```

Waiting results use the same top-level keys with `state="in_progress"`, `data={}`, and `incomplete=true`; they include `job_id`, `result_url`, and `events_url`.

Cached equal-SHA reads never enqueue. Uncached calls run preflight and intake, then wait up to `MCP_WAIT_SECONDS=45` in 250 ms intervals. A completed `scan` projection applies `min_severity`, then `limit` (maximum 200), or hides findings when `summary_only=true`; pagination counts are computed from the complete report before trimming. `map` projects the graph and caps nodes at `max_nodes`. `brief` sets `mode` and `max_questions`. `trace` performs deterministic target resolution in the order exact node ID, exact normalized file path, exact route path, then case-insensitive label/file/ID substring.

Trimming is deterministic and always sets `incomplete=true` and `truncated=true`:

1. Scan: drop trailing findings, then source excerpts, then warning detail.
2. Map: drop findings, flows, edges, clusters, then trailing nodes.
3. Brief: drop questions, reading steps, flows, long strings, Mermaid, then warnings.
4. Trace: drop findings, flows, edges, then trailing downstream/upstream neighbors.

The tool never returns more than 32,000 characters, including the `incomplete` marker. Invalid repository URLs or tool arguments return a normal MCP tool result with `isError=true` and `structuredContent={"error":{"code":"...","message":"..."}}`.

## 12. Badge SVG contract

- Path: `GET /badge/{owner}/{repo}.svg`; style query is optional and exactly `flat` or `flat-square`. Default is `flat-square`.
- The SVG has one left label segment with text `vibecheck` and one right status segment. It uses only inline SVG geometry and attributes, no `<style>`, external font, script, image, entity, or hyperlink.
- Verdict mapping and colors are fixed:

| Verdict | Text | Right fill |
| --- | --- | --- |
| `ready` | `ready` | `#1a7f37` |
| `fix_before_launch` | `fix soon` | `#8a5a00` |
| `do_not_deploy` | `blocked` | `#b42318` |
| `unknown` / no scan | `no scan` | `#57606a` |

The left segment is `#57606a`; all text is `#ffffff`. Flat uses `rx="3"`; flat-square uses `rx="0"`. Height is 20 px; segment widths are computed deterministically from character count (6 px per ASCII character plus 12 px padding), so no font measurement or client input controls geometry.

All text and attribute values are XML-escaped with `xml.sax.saxutils.escape`; style is selected from an enum, never interpolated. Response headers are `Content-Type: image/svg+xml; charset=utf-8`, `Cache-Control: public, max-age=300`, `ETag: "<sha256>"`, and `X-Content-Type-Options: nosniff`. SVG uses `role="img"` and an escaped `<title>` containing the verdict. Matching `If-None-Match` returns 304 with no body. 300 seconds is the maximum cache TTL.

## 13. Artifact sandbox, CSP, and clipboard bridge

### 13.1 Embedding and headers

Default deployment (`ARTIFACT_ORIGIN` empty) serves artifacts from `PRIMARY_ORIGIN` and embeds them as:

```html
<iframe src="/artifacts/owner/repo/sha/kind#vc-bridge=<nonce>"
        sandbox="allow-scripts"
        referrerpolicy="no-referrer"
        loading="lazy"></iframe>
```

When set, `ARTIFACT_ORIGIN` is a separate origin and the `src` origin is replaced with it. The iframe attribute remains exactly `sandbox="allow-scripts"`. No `allow-same-origin`, `allow-popups`, `allow-top-navigation`, `allow-forms`, or `allow-modals` token is permitted.

Every artifact response sends:

```text
Content-Security-Policy: default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors <PRIMARY_ORIGIN>
Content-Type: <artifact media type>
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: clipboard-read=(), camera=(), microphone=(), geolocation=(), payment=(), usb=()
Set-Cookie: <never present>
```

When served from `ARTIFACT_ORIGIN`, `Cross-Origin-Resource-Policy` is `cross-origin`; no other header changes. `frame-ancestors` contains one origin and no wildcard. HTML, CSS, and JS output from the scanner is treated as hostile data and is never injected into a primary-origin template.

The viewer CSP is `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-src 'self' <ARTIFACT_ORIGIN>; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. When `ARTIFACT_ORIGIN` is empty, the `frame-src` list is just `'self'`.

### 13.2 Clipboard bridge protocol

The viewer generates a fresh 128-bit nonce per iframe, passes it only in the URL fragment, and keeps it in a closure. The fragment is not sent to the server. After injection into a served HTML artifact, `artifact-bridge.js` reads and removes the fragment. It posts only these versioned messages:

```json
{"type":"vibecheck:clipboard:ready","v":1,"token":"<nonce>"}
```

```json
{"type":"vibecheck:clipboard:request","v":1,"token":"<nonce>","request_id":"<1-64 chars>","text":"<<=65536 UTF-8 bytes>"}
```

```json
{"type":"vibecheck:clipboard:result","v":1,"token":"<nonce>","request_id":"<same>","ok":true,"reason":null}
```

Validation on the parent is mandatory in this order: `event.source === iframe.contentWindow`; origin is literal `"null"` in opaque mode or exactly `ARTIFACT_ORIGIN` in separate-origin mode; message is a plain object; exact `"vibecheck:clipboard:request"` type; `v===1`; constant-time string comparison of token; `request_id` matches `^[A-Za-z0-9_-]{1,64}$`; text is a string whose UTF-8 length is at most 65,536 bytes; source completed the `ready` handshake; and fewer than 10 requests occurred in the last 10 seconds.

Only then does the parent call `navigator.clipboard.writeText(text)`. Success or a bounded fixed failure reason is posted to `iframe.contentWindow` with target origin `ARTIFACT_ORIGIN` when configured and `"*"` in opaque mode. The parent never evaluates a message, injects text as HTML, navigates, or accepts file/selection objects. Excess requests return `ok=false,"reason":"rate_limited"` without writing to the clipboard. Requests time out after two seconds. The child exposes a single copy helper that performs this protocol and also supports a visible, readonly `<textarea>` fallback when the Clipboard API rejects.

## 14. Badge and raw sanitization

`.mmd` sanitization is applied once when produced and again before response: reject non-UTF-8; strip NUL/C0 controls except LF and TAB; remove `%%{...}%%` directives; remove `<script`, `<iframe`, `<object`, `<embed`, `<svg`, and event-handler attributes case-insensitively; reject/excerpt beyond 65,536 bytes; disallow `click` directives and external links; keep only `flowchart`/`graph` content. Violations fail with `INVALID_ARTIFACT` rather than returning partially sanitized markup.

Raw Markdown is UTF-8 with at most 8 MiB, served as `text/markdown`, and never rendered server-side. The response adds no HTML wrapper.

## 15. Configuration

Environment parsing is strict: unknown enum values fail startup; booleans accept only `true`/`false`. Origin values must be a single ASCII scheme+host+optional port with no path, query, fragment, credentials, or trailing slash. Production startup rejects placeholder secrets and requires HTTPS origins.

| Variable | Type | Default | Rules |
| --- | --- | --- | --- |
| `APP_ENV` | enum | `development` | `development|test|production` |
| `PORT` | int | `8000` | 1..65535 |
| `DATABASE_URL` | str | `postgresql+asyncpg://vibecheck:vibecheck@localhost:5432/vibecheck` | Required in production; accept Render's `postgresql://` and normalize the SQLAlchemy driver to `postgresql+asyncpg://` |
| `REDIS_URL` | str | `redis://localhost:6379/0` | Required in production |
| `GITHUB_TOKEN` | str | empty | Optional; public-only filter always runs; never passed to child/logged |
| `PRIMARY_ORIGIN` | origin | `http://localhost:8000` | HTTPS in production |
| `ARTIFACT_ORIGIN` | origin or empty | empty | Empty means same-origin opaque sandbox; otherwise a distinct HTTPS origin in production |
| `MCP_ALLOWED_ORIGINS` | CSV origins | `http://localhost:8000` | Exact normalized origins; empty means only absent Origin allowed |
| `VIBECHECK_OFFLINE_DEFAULT` | bool | `true` | Default for newly queued jobs; no per-request override in v1 |
| `RATE_FRESH_SCANS_PER_HOUR` | int | `5` | 1..10000 |
| `MCP_RATE_LIMIT_PER_MINUTE` | int | `60` | 1..10000 |
| `ARTIFACT_TTL_HOURS` | int | `24` | 1..720; latest and SSE state follow it |
| `MAX_REPO_KB` | int | `100000` | 1..100000; GitHub metadata `size` must be >0 and <= this value |
| `MAX_WORKTREE_KB` | int | `262144` | 1..524288 |
| `MAX_ARTIFACT_BYTES` | int | `8388608` | 1024..8388608 |
| `MAX_BUNDLE_BYTES` | int | `33554432` | 16384..33554432 |
| `MCP_MAX_BODY_BYTES` | int | `65536` | 1024..65536 |
| `MCP_WAIT_SECONDS` | int | `45` | 1..60 |
| `META_CACHE_TTL_SECONDS` | int | `300` | 1..300; never extended above five minutes |
| `SCAN_LOCK_TTL_SECONDS` | int | `180` | 60..300 |
| `CLONE_TIMEOUT_SECONDS` | int | `20` | 5..20 |
| `SCAN_DEADLINE_SECONDS` | int | `60` | 30..60 |
| `SSE_KEEPALIVE_SECONDS` | int | `15` | 5..30 |
| `TRUSTED_PROXY_HOPS` | int | `1` | 0..5 |
| `IP_HASH_SECRET` | str | `local-dev-ip-hash-secret` | Required and >=32 chars in production |
| `LOG_LEVEL` | enum | `INFO` | `DEBUG|INFO|WARNING|ERROR`; production disallows DEBUG |
| `VIBECHECK_BIN` | str | `vibecheck` | Absolute path or bare executable found on child PATH |
| `VIBECHECK_MIN_VERSION` | str | `2.2.1` | Must remain `2.2.1` for v1 |
| `WORKER_CONCURRENCY` | int | `2` | 1..16 |

## 16. Strict disjoint file ownership

A path pattern appears in exactly one row. Wave 3 may add files in its row but may not edit Wave 1 or Wave 2 files; integration that would require an edit is instead exposed through a new assembly file. Shared contracts are consumed from `app/models.py`, `app/config.py`, and Protocols owned by Wave 1.

| Owner | Production files | Test / documentation files |
| --- | --- | --- |
| **Wave 1** | `pyproject.toml`, `alembic.ini`, `app/__init__.py`, `app/config.py`, `app/logging.py`, `app/errors.py`, `app/models.py`, `app/db.py`, `app/redis.py`, `app/urls.py`, `app/github.py`, `app/health.py`, `app/factory.py`, `app/cleanup.py`, `app/security/**`, `app/services/scan_intake.py`, `app/artifacts/**`, `app/executor/**`, `app/queue/__init__.py`, `app/queue/base.py`, `app/migrations/**`, `app/routes/__init__.py` | `tests/conftest.py`, `tests/unit/**`, `tests/security/test_url_validator.py`, `tests/security/test_preflight_ssrf.py`, `tests/security/test_executor_isolation.py`, `tests/security/test_artifact_bomb.py` |
| **Wave 2A** | `app/worker/**`, `app/queue/taskiq.py`, `app/routes/jobs.py`, `app/sse.py` | `tests/worker/**`, `tests/api/test_jobs.py`, `tests/api/test_sse.py` |
| **Wave 2B** | `app/routes/pages.py`, `app/routes/artifacts.py`, `app/templates/**`, `app/static/**` | `tests/ui/**` |
| **Wave 2C** | `app/routes/raw.py`, `app/routes/badge.py`, `app/routes/mcp.py`, `app/mcp/**`, `app/raw.py`, `app/badge.py` | `tests/services/test_raw.py`, `tests/services/test_badge.py`, `tests/mcp/**` |
| **Wave 2D** | `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `render.yaml`, `.github/workflows/ci.yml`, `README.md` | `tests/packaging/**`, `scripts/**` |
| **Wave 3** | `app/main.py`, `docs/runbooks/**`, `docs/reviews/v1-final-review.md` | `tests/integration/**`, `tests/e2e/**`, `tests/redteam/**` |

Additional ownership rules:

- A teammate in 2A–2D must request a contract change in a review thread; they do not edit `app/models.py`, `app/config.py`, or Wave 1 modules.
- `app/main.py` is the only assembly point and is owned by Wave 3. It imports each track's `router` and mounts static files.
- Tests never import another track's test helpers. Wave 1's `tests/conftest.py` exposes only fixtures based on Wave 1 contracts.
- Generated browser assets are committed static files; no generated file path is shared between tracks.

## 17. Test strategy

### 17.1 Unit and contract tests

- Pydantic round trips, enum values, timezone serialization, forbidden extra fields, summary schema versions, and artifact completeness.
- URL corpus with accepted canonical URLs and rejected userinfo, ports, IP literals, Unicode/percent-encoded separators, query/fragment, dot segments, `.git` suffix, whitespace, controls, trailing slash, and reserved owners.
- GitHub client with injected HTTP transport: public success, private, disabled, empty, oversized, missing, 301/302, invalid branch/SHA, rate limit, timeout, malformed JSON, and token-redaction canary.
- SQL migration up/down against disposable PostgreSQL; uniqueness for one active SHA; cascade deletion; exact TTL selection; gzip checksum/ratio handling.
- Redis limiter with real disposable Redis and Lua concurrency; coalescing 100 concurrent requests creates one active row and one queue message; lock expiry, compare-delete, and worker-loss reconciliation.
- Executor fake `git`/`vibecheck` binaries verify exact argv, allowlisted env, rlimits, timeout kill, cancellation cleanup, symlink output rejection, size cap, schema rejection, nine output filenames, and secret canary rejection.
- SSE sequence persistence, last-event replay, deduplication, keepalive, reconnect, and terminal close.
- Badge golden SVG bytes for all verdicts/styles plus XML escaping and ETag 304.
- MCP protocol tests cover initialize/discover, notifications, batch rejection, body/content-type/origin policy, error codes, tool schemas, every tool projection, deterministic trimming under 32,000 characters, and no session header.

### 17.2 Security red-team suite

`tests/redteam/` contains executable attacks rather than prose: SSRF corpus, redirect attempts, `file://`/local protocol config, hostile `.gitattributes`/hooks, symlink escape, oversized checkout, compressed artifact ratio, env/database/Redis/GitHub token canaries, hostile finding HTML in report/brief/map, MCP origin/browser attacks, oversized MCP bodies, rate-limit races, and iframe sandbox attribute assertions. A red-team test must assert both rejection and absence of the canary in response/log/artifact output.

### 17.3 Integration and deployment

- `docker compose` starts web, worker, PostgreSQL, and Redis with migrations; a fake GitHub transport in test mode scans the sibling `samples/messy_app` or an injected local fixture through the normal queue path.
- A completed job writes all nine artifacts, `repo_latest`, viewer, summary, raw, badge, and MCP cached results.
- Non-root Docker smoke runs `id -u`, `vibecheck --version`, and `vibecheck doctor --json` (all seven scanner adapters present), then starts web and worker health checks.
- Render Blueprint is checked by `render blueprints validate render.yaml`; an independent YAML assertion confirms the Key Value resource has `type: keyvalue` and `ipAllowList: []` and no persistent disk is present.

### 17.4 Playwright live audit

The browser suite runs against the composed stack and asserts:

- Zero console errors and zero failed network requests caused by missing assets.
- `sandbox="allow-scripts"` on every artifact iframe and no `allow-same-origin`.
- Clipboard bridge success, token/origin rejection, rate limit, and fallback.
- WCAG AA contrast ratio of at least 4.5 for normal text in both themes.
- No horizontal overflow at 1440×900 and 390×844.
- URL swap, job progress/reconnect, three viewer tabs, downloads/copy actions, badge rendering, and MCP error visibility.

## 18. Compatibility and rollout notes

- The service pins `vibecheck>=2.2.1,<3` and validates output schema versions before persisting.
- `render.yaml` uses one Docker image for web/worker/cron, Render Postgres, and a Render Key Value with `type: keyvalue` and `ipAllowList: []`. No disk is defined.
- `preDeployCommand` runs `alembic upgrade head` exactly once before web startup.
- The hourly cron command is `python -m app.cleanup`; both web and worker images use the same non-root UID/GID.
- A task is not complete until its focused tests are green. Wave 3 must pass the master Definition of Done before release; deployment is manual and no agent pushes to a remote automatically.
