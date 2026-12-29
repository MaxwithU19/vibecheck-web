# vibecheck-web v1.0 — Master Engineering Directive (Hosted Scanner, Badges & Streamable HTTP MCP)

Build `MaxwithU19/vibecheck-web`: hosted public-repository web scanner, shareable visual
explorer, README badge service, and hosted read-only MCP endpoint for
`MaxwithU19/vibecheck` v2.2+, deployed via one-click **Render** (`render.yaml`).

## Non-negotiable invariants

1. **GitHub-only public repo gate (zero SSRF):** accept only canonical
   `https://github.com/<owner>/<repo>`. Reject raw IPs, private networks, non-GitHub hosts,
   credentials in URLs, query/fragment injection, `..` traversal, HTTP redirects during
   preflight or clone.
2. **Preflight before clone:** GitHub REST `/repos/{owner}/{repo}` first. Reject private,
   missing/empty (`size == 0`), oversized (`size > 100_000` KB) with 400/413.
3. **Neutralized ephemeral clone:** fresh `mkdtemp`, `GIT_TERMINAL_PROMPT=0`,
   `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`,
   `protocol.file.allow=never`, LFS smudge/process disabled, `--depth 1 --single-branch
   --no-tags`, 20s timeout, guaranteed cleanup in `finally`.
4. **Zero secret leakage to subprocesses/outputs:** scrub child env completely (never
   `DATABASE_URL`, `REDIS_URL`, `GITHUB_TOKEN`); `resource.setrlimit` caps; hard 60s
   wall-clock timeout.
5. **100% deterministic public scans:** never `--ai`; `--offline` configurable via
   `VIBECHECK_OFFLINE_DEFAULT=true` or bounded online.
6. **Strict browser sandbox:** never `sandbox="allow-scripts allow-same-origin"` on a
   same-origin iframe. Default `sandbox="allow-scripts"` (opaque origin) or separate
   `ARTIFACT_ORIGIN` with `frame-ancestors <PRIMARY_ORIGIN>`.
7. **Stateless horizontal scaling:** no Render Persistent Disks; state only in Render
   Postgres + Render Key Value (Redis).

## Stack / render.yaml

- Web service `vibecheck-web` (docker, FastAPI+Uvicorn, Jinja2 + vanilla JS/CSS, no CDN).
- Worker `vibecheck-worker` (docker, Taskiq with `RedisStreamBroker` — not ListQueueBroker).
- Render Key Value `vibecheck-kv` (`type: keyvalue`, `ipAllowList: []`): Taskiq stream
  broker, Pub/Sub SSE progress, coalescing locks `lock:scan:{owner}:{repo}:{sha}`, per-IP
  rate limits.
- Render Postgres (`databases:`): `scan_jobs`, `scan_artifacts` (gzipped BYTEA; report.html,
  map.html, brief.html, scan.json, map.json, brief.json, prompt.md, brief.md, map.mmd),
  `repo_latest`. async SQLAlchemy 2.0 + asyncpg + migrations via `preDeployCommand`.
- Cron `vibecheck-cleanup` (`0 * * * *`): purge artifacts/jobs older than
  `ARTIFACT_TTL_HOURS` (default 24), reap orphaned running jobs older than 5 min.

## Pluggable interfaces

- `ArtifactStore` (storage/base.py): `put_bundle`, `get_artifact`, `get_latest_summary`,
  `purge_expired`; `PostgresArtifactStore` (default) + `MemoryArtifactStore`.
- `ScanExecutor` (executor/base.py): `execute_scan(req, progress_cb) -> ExecutionResult`;
  `SubprocessScanExecutor` (clone + scrub + rlimit + timeout + `vibecheck scan/map/brief`
  → temp output dir outside repo).

## Product surface

### Pillar A — URL-swap, landing, coalescing, SSE
- `GET /` landing (dark/light, no CDN): input, 3 demo repos, trust strip.
- `GET /{owner}/{repo}` URL swap: strict validation (reserved routes blocked: api, r, badge,
  mcp, healthz, static, docs), GitHub preflight + Redis metadata cache, default branch
  sha: cache hit → 302 to `/r/{owner}/{repo}/{short_sha}`; coalescing hit → live progress
  page for existing job; fresh → per-IP sliding-window rate limit (default 5 fresh/hour),
  acquire coalescing lock, enqueue Taskiq job, progress page.
- `GET /jobs/{job_id}`, `GET /api/jobs/{job_id}/events` SSE (`preflight`, `cloning`,
  `scanning`, `mapping`, `briefing`, `saving`, `complete`, `failed`); replay on reconnect.
- `POST /api/scans` → `{job_id,status,result_url,events_url}`.

### Pillar B — 3-tab shareable viewer + sandboxed artifacts
- `GET /r/{owner}/{repo}/{short_sha}`: header (owner/repo@sha, readiness pill, counts,
  4 lens badges, timestamp), actions (copy share link, copy prompt bundle, download
  `.mmd`, copy badge markdown, re-scan), 3 tabs → self-contained report/map/brief HTML,
  GitHub deep links.
- `GET /artifacts/{owner}/{repo}/{short_sha}/{kind}`: dual-mode sandbox. With
  `ARTIFACT_ORIGIN`: CSP frame-ancestors PRIMARY_ORIGIN, no cookies. Default: iframe
  `sandbox="allow-scripts"`; strict `postMessage` clipboard bridge (type/size/rate checks).
  Headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strict CSP.

### Pillar C — Raw endpoints + SVG badge
- `GET /{owner}/{repo}.md` (text/markdown: prompt bundle + brief overview).
- `GET /{owner}/{repo}.mmd` (text/plain: sanitized Mermaid).
- `GET /api/r/{owner}/{repo}/{short_sha}/summary.json`.
- `GET /badge/{owner}/{repo}.svg` (flat-square SVG; green/amber/red/slate;
  `?style=flat|flat-square`; Cache-Control max-age=300, ETag, nosniff, XML escaping).

### Pillar D — Streamable HTTP MCP (`POST /mcp`)
- JSON-RPC 2.0 `application/json`; 202 for notifications; 405 for GET/DELETE; Origin
  validation against `MCP_ALLOWED_ORIGINS` (absent Origin allowed for CLI clients; mismatch
  403); `initialize` (2025-06-18), `server/discover` (2026-07-28), `tools/list`, `tools/call`;
  stateless (no session cookies/Mcp-Session-Id); 64 KB body cap; per-IP rate limit; 32,000
  char response budget.
- Tools: `vibecheck_web_scan(repo_url, limit=25, min_severity=None, summary_only=False)`,
  `vibecheck_web_map(repo_url, detail="clustered", max_nodes=60)`,
  `vibecheck_web_brief(repo_url, mode="overview", max_questions=10)`,
  `vibecheck_web_trace_flow(repo_url, target)`.
- Cached instantly; uncached runs/awaits coalesced job up to ~45s; else structured
  `in_progress` with job_id/result_url.

### Pillar E — Ops
- `GET /healthz`, `GET /readyz` (Postgres+Redis), structured redacted JSON logs,
  `docker-compose.yml` (web+worker+postgres+redis).

## Waves

- Wave 0: architect (this doc → `v1-architecture.md`, `v1-implementation-plan.md`).
- Wave 1: core infra & security perimeter (config, logging, URL validator, GitHub preflight,
  artifacts, migrations, rate limiter, coalescing, SubprocessScanExecutor) + review.
- Wave 2 (parallel): 2A Taskiq worker + SSE + coalescing; 2B frontend shell/3-tab viewer +
  Playwright; 2C badges/raw/MCP; 2D Docker/render.yaml/compose/CI/README.
- Wave 3: integration; red-team + Playwright; final independent review.

## Definition of Done

1. `python3 -m pytest tests -v` 100% passing; 2. ruff clean; 3. render.yaml validates
   against Render schema (type keyvalue + ipAllowList []); 4. Playwright live audit
   (0 console errors, sandbox allow-scripts w/o allow-same-origin, clipboard bridge,
   contrast ≥4.5, no overflow 1440/390); 5. Docker build + non-root + doctor 7 scanners;
   6. live MCP smoke (discover, initialize, tools/list, tools/call ≤32k, Origin 403,
   GET 405); 7. Render deployment runbook.
   Do NOT push to remote automatically.
