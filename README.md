# vibecheck-web

Hosted public-repository scanner for [VibeCheck](https://github.com/MaxwithU19/vibecheck)
v2.2+, with a three-tab shareable explorer, README badges, raw exports, and a stateless
Streamable HTTP MCP endpoint.

vibecheck-web accepts only canonical public `https://github.com/<owner>/<repo>` URLs. It
never clones private repositories, never enables AI analysis, and never modifies a scanner
repository. All service state lives in Render PostgreSQL and Render Key Value.

## Deploy to Render

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/MaxwithU19/vibecheck-web)

1. Click **Deploy to Render** (or create a Blueprint from your repo) and select the branch
   to deploy.
2. Render reads [`render.yaml`](render.yaml) and creates:
   - `vibecheck-web` — Docker web service with a `/healthz` check and
     `preDeployCommand: alembic upgrade head`.
   - `vibecheck-worker` — Docker background worker consuming the Taskiq Redis stream.
   - `vibecheck-cleanup` — hourly cron (`0 * * * *`) that purges expired artifacts and
     reaps orphaned running jobs.
   - `vibecheck-db` — Render PostgreSQL (`scan_jobs`, `scan_artifacts`, `repo_latest`).
   - `vibecheck-kv` — Render Key Value (`type: keyvalue`, `ipAllowList: []`, internal-only)
     for the Taskiq stream, SSE pub/sub, coalescing locks, and rate limits.
3. Set `GITHUB_TOKEN` when prompted (optional but recommended). Use a read-only token for
   public repository metadata. It raises the GitHub API rate limit and is never passed to
   scanner subprocesses.
4. Confirm the origins. The blueprint defaults to
   `https://vibecheck-web.onrender.com`. If Render assigns a different hostname or you add
   a custom domain, update **both** `PRIMARY_ORIGIN` and `MCP_ALLOWED_ORIGINS` on the
   `vibecheck-web`, `vibecheck-worker`, and `vibecheck-cleanup` services.
5. Leave `ARTIFACT_ORIGIN` empty unless you set up a separate artifact origin (see below).
6. After the first deploy, verify:
   - `https://<your-service>.onrender.com/healthz` returns `{"status":"ok"}`.
   - `https://<your-service>.onrender.com/readyz` reports PostgreSQL and Redis ready.
   - The first scan completes through the worker and appears at `/r/<owner>/<repo>/<sha>`.

The checked-in blueprint uses Render's paid `0.5c-512mb` plan for the web service because
`preDeployCommand` requires a paid web service. The worker and cron also require paid
compute; PostgreSQL uses `basic-256mb` so deployments do not expire after 30 days. Key
Value uses the free plan because Redis is an ephemeral cache/broker.

### Render environment variables

| Variable | Source / value | Purpose |
| --- | --- | --- |
| `APP_ENV` | `production` | Enables production configuration guards. |
| `DATABASE_URL` | `fromDatabase: vibecheck-db` | PostgreSQL connection string; normalized to asyncpg. |
| `REDIS_URL` | `fromService: vibecheck-kv` | Taskiq stream, SSE pub/sub, locks, and rate limits. |
| `GITHUB_TOKEN` | `sync: false` | Optional read-only GitHub preflight token; never exposed to scans. |
| `PRIMARY_ORIGIN` | HTTPS origin | Public service origin used by CSP and links. |
| `ARTIFACT_ORIGIN` | Empty or distinct HTTPS origin | Optional isolated origin for sandboxed artifact HTML. |
| `MCP_ALLOWED_ORIGINS` | CSV of origins | Browser origins permitted to call `POST /mcp`. |
| `VIBECHECK_OFFLINE_DEFAULT` | `true` | Deterministic offline scans by default. |
| `RATE_FRESH_SCANS_PER_HOUR` | `5` | Per-IP sliding window for fresh scans. |
| `ARTIFACT_TTL_HOURS` | `24` | Retention for artifacts, jobs, badges, and SSE state. |
| `IP_HASH_SECRET` | `generateValue: true` | HMAC secret for privacy-preserving IP hashes (32+ chars). |
| `WORKER_CONCURRENCY` | `2` | Taskiq worker processes per worker instance. |
| `TRUSTED_PROXY_HOPS` | `1` | X-Forwarded-For hops trusted behind Render's proxy. |
| `LOG_LEVEL` | `INFO` | Structured redacted JSON logging level. |

`preDeployCommand` runs `alembic upgrade head` once before each web deploy. Do not run
migrations from the application start command.

### Custom `ARTIFACT_ORIGIN` setup

By default, generated report/map/brief HTML is served from the primary origin inside an
iframe with `sandbox="allow-scripts"` and **no** `allow-same-origin`, so it runs in an
opaque origin. A separate artifact origin adds defense in depth:

1. Create a second Render web service from this repository and Dockerfile (for example
   `vibecheck-artifacts`), using `dockerCommand: web`.
2. Give it the same `DATABASE_URL`, `REDIS_URL`, and `APP_ENV=production` as the primary
   service, plus the same `IP_HASH_SECRET` value (32+ characters).
3. Set its `PRIMARY_ORIGIN` to the primary service origin
   (`https://vibecheck-web.onrender.com`) and its `ARTIFACT_ORIGIN` to the new service
   origin (`https://vibecheck-artifacts.onrender.com` or a custom HTTPS domain such as
   `https://artifacts.example.com`).
4. On the primary `vibecheck-web` service (and its worker/cron siblings so configuration
   stays consistent), set `ARTIFACT_ORIGIN` to that same distinct HTTPS origin.
5. Redeploy both services. Viewer iframes continue to use `sandbox="allow-scripts"` and
   load artifact URLs from `ARTIFACT_ORIGIN`. Artifact responses send
   `Content-Security-Policy: ... frame-ancestors <PRIMARY_ORIGIN>`,
   `Cross-Origin-Resource-Policy: cross-origin`, `X-Content-Type-Options: nosniff`, and no
   cookies. `PRIMARY_ORIGIN` and `ARTIFACT_ORIGIN` must be different HTTPS origins in
   production.

## Streamable HTTP MCP

The hosted MCP endpoint is served at `POST https://<your-service>.onrender.com/mcp`. It is
stateless JSON-RPC 2.0 over Streamable HTTP: there are no session cookies, API keys, or
`Mcp-Session-Id` headers.

- Protocol versions: `2025-06-18` (`initialize`) and `2026-07-28` (`server/discover`).
- Methods: `initialize`, `server/discover`, `tools/list`, and `tools/call`.
- `GET` and `DELETE` return `405` with an `Allow` header; notifications return `202`.
- Requests are capped at 64 KiB. Every tool response is deterministically trimmed to at
  most 32,000 characters and reports `incomplete: true` when data is removed.
- `Origin` is optional for command-line clients. Browsers must send an origin listed in
  `MCP_ALLOWED_ORIGINS`; a mismatch returns `403`.
- Read-only tools:
  - `vibecheck_web_scan(repo_url, limit=25, min_severity=None, summary_only=False)`
  - `vibecheck_web_map(repo_url, detail="clustered", max_nodes=60)`
  - `vibecheck_web_brief(repo_url, mode="overview", max_questions=10)`
  - `vibecheck_web_trace_flow(repo_url, target)`

Quick check:

```bash
curl -sS https://vibecheck-web.onrender.com/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

### Claude Code

```bash
claude mcp add --transport http vibecheck https://vibecheck-web.onrender.com/mcp
```

Or commit a project `.mcp.json`:

```json
{
  "mcpServers": {
    "vibecheck": {
      "type": "http",
      "url": "https://vibecheck-web.onrender.com/mcp"
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "vibecheck": {
      "url": "https://vibecheck-web.onrender.com/mcp"
    }
  }
}
```

### OpenCode

```bash
opencode mcp add vibecheck --url https://vibecheck-web.onrender.com/mcp
```

Or add to `opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "vibecheck": {
        "type": "remote",
        "url": "https://vibecheck-web.onrender.com/mcp"
      }
    }
  }
}
```

### Windsurf

Add to the file opened by **Cascade → MCPs → Open MCP config file**
(`~/.config/devin/mcp_config.json` on recent builds, or
`~/.codeium/windsurf/mcp_config.json` on earlier Windsurf builds):

```json
{
  "mcpServers": {
    "vibecheck": {
      "serverUrl": "https://vibecheck-web.onrender.com/mcp"
    }
  }
}
```

Refresh the MCP list in Cascade after saving. For local development, replace the hosted URL
with `http://localhost:8000/mcp`.

## Architecture

```mermaid
flowchart LR
    browser[Browser] --> web[FastAPI web service]
    mcp[MCP client] --> web
    web --> github[GitHub REST preflight]
    web --> pg[(Render PostgreSQL)]
    web --> kv[(Render Key Value)]
    web --> queue[Taskiq Redis stream]
    queue --> worker[Taskiq worker]
    worker --> executor[Subprocess scan executor]
    executor --> cli[vibecheck CLI + 7 scanners]
    worker --> pg
    worker --> kv
    cron[Hourly cleanup cron] --> pg
    cron --> kv
```

- **Web (`app.main:app`)** validates URLs, runs GitHub preflight, coalesces work, enforces
  rate limits, serves the landing/viewer/raw/badge/MCP routes, and relays SSE progress.
- **Queue** is a Taskiq `RedisStreamBroker` stream (`taskiq:stream:vibecheck:scan`).
  Concurrent requests for the same commit coalesce onto one job.
- **Worker** clones a pinned commit, runs `vibecheck scan`, `vibecheck map`, and
  `vibecheck brief`, compresses the nine artifacts into PostgreSQL, updates `repo_latest`,
  and publishes replayable progress events.
- **Cleanup** runs hourly to remove artifacts and jobs past `ARTIFACT_TTL_HOURS` and to
  reap running jobs whose heartbeat is older than five minutes.
- **Artifacts** are served by immutable `owner/repo/sha/kind` paths, never by filesystem
  path. HTML artifacts are always framed with `sandbox="allow-scripts"`.

## Security model

- **GitHub-only intake (zero SSRF):** only canonical
  `https://github.com/<owner>/<repo>` is accepted. Raw IPs, private or non-GitHub hosts,
  credentials, ports, queries, fragments, dot segments, `.git` suffixes, reserved routes,
  and redirects are rejected before any outbound request.
- **Preflight before queueing:** GitHub REST confirms the repository is public, non-empty,
  not disabled, and at most `MAX_REPO_KB` (100,000 KB). Metadata is cached for at most 300
  seconds, and the resolved default-branch commit SHA is pinned.
- **Neutralized ephemeral clone:** every scan uses a fresh `mkdtemp` with `--depth 1`,
  `--single-branch`, `--no-tags`, hooks/fsmonitor/symlinks/LFS/submodules disabled, a
  20-second timeout, a pinned-SHA verification after checkout, and guaranteed cleanup.
- **Isolated child processes:** scanner children receive an allowlisted environment only
  (never `DATABASE_URL`, `REDIS_URL`, `GITHUB_TOKEN`, or proxy variables), strict resource
  limits, a hard 60-second deadline, output caps, and a secret-leak guard on generated
  artifacts.
- **Deterministic scans:** `--ai` is never passed. `VIBECHECK_OFFLINE_DEFAULT=true` keeps
  scans deterministic by default; online mode remains bounded.
- **Sandboxed shippable HTML:** artifact responses use a restrictive CSP, `nosniff`,
  `no-referrer`, no cookies, and `frame-ancestors <PRIMARY_ORIGIN>`. The viewer embeds
  artifacts only with `sandbox="allow-scripts"` and never grants `allow-same-origin`,
  `allow-top-navigation`, `allow-popups`, `allow-forms`, or `allow-modals`.
- **Stateless horizontal scaling:** no Render persistent disks and no process-local
  coordination. PostgreSQL is the source of truth; Redis is a cache, stream, lock, and
  replay log.
- **Bounded public surface:** per-IP sliding-window rate limits, 64 KiB MCP body cap,
  32,000-character MCP responses, origin validation, and redacted structured logs.

## Local development

Requirements: Docker with Compose v2. The image bundles Python 3.11, Node 20, git, the
VibeCheck CLI, and all seven scanners (ruff, bandit, pip-audit, semgrep, gitleaks, ESLint +
`@typescript-eslint/parser`, and npm audit).

```bash
docker compose up --build
```

Compose starts PostgreSQL and Redis with health checks, runs the one-shot `migrate`
service (`alembic upgrade head`), then starts `web` and `worker`. Open
<http://localhost:8000>.

Optional hosted GitHub preflight token:

```bash
GITHUB_TOKEN=github_pat_... docker compose up --build
```

Useful commands:

```bash
# Full test suite and lint
python3 -m pip install -e ".[dev]" pyyaml jsonschema
python3 -m ruff check .
python3 -m ruff format --check .
python3 -m pytest tests -q

# Validate Render Blueprint and Compose
python3 scripts/render_validate.py
docker compose config --quiet

# Container smoke checks
docker compose run --rm web id -u
docker compose run --rm worker vibecheck --version
docker compose run --rm worker vibecheck doctor --json

# Inspect the database
docker compose exec postgres psql -U vibecheck -d vibecheck

# Stop and remove local data
docker compose down -v
```

The Docker build installs VibeCheck from the immutable commit
`51979b3010021637ec6745ed59e4517352a10282` on the upstream `v2.2` branch. Override the
ref for a local experiment with `docker compose build --build-arg VIBECHECK_GIT_REF=<ref>`.

### Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Landing page and URL swap form. |
| `GET` | `/{owner}/{repo}` | Preflight, coalescing, and redirect to the viewer or job. |
| `POST` | `/api/scans` | Queue a scan and return job/result/event URLs. |
| `GET` | `/r/{owner}/{repo}/{short_sha}` | Three-tab shareable viewer. |
| `GET` | `/artifacts/{owner}/{repo}/{short_sha}/{kind}` | Sandboxed artifact delivery. |
| `GET` | `/api/jobs/{job_id}/events` | Replayable SSE progress stream. |
| `GET` | `/{owner}/{repo}.md` | Prompt bundle and brief Markdown. |
| `GET` | `/{owner}/{repo}.mmd` | Sanitized Mermaid source. |
| `GET` | `/badge/{owner}/{repo}.svg` | Flat or flat-square README badge. |
| `POST` | `/mcp` | Stateless Streamable HTTP MCP endpoint. |
| `GET` | `/healthz`, `/readyz` | Liveness and dependency readiness checks. |
