# vibecheck-web v1.0 — Release Report

**Date:** 2026-12-29
**Repo:** `/root/vibecheck-web` (local git, branch `main`, 36 commits, 133 files, ~4,920 LoC in `app/`)
**Status:** all waves complete · independent final review **RELEASE READY: yes** (round 2)
**Not pushed** (per directive)

---

## 1. What was built

A hosted public-repository scanner for `MaxwithU19/vibecheck` v2.2+:

| Component | Implementation |
|---|---|
| **Web** (`vibecheck-web`) | FastAPI + Uvicorn, Jinja2 templates + vanilla JS/CSS (no CDN, no build step) |
| **Worker** (`vibecheck-worker`) | Taskiq with `RedisStreamBroker` (streams — no lost jobs on restart) |
| **Key Value** (`vibecheck-kv`) | Render Key Value, `type: keyvalue`, `ipAllowList: []`: Taskiq stream, Redis Pub/Sub SSE, coalescing locks, rate limits, metadata cache |
| **Postgres** | `scan_jobs`, `scan_artifacts` (gzipped BYTEA, 9 artifact kinds), `repo_latest`; async SQLAlchemy 2 + asyncpg; Alembic migrations (0001 initial, 0002 per-job summary) via `preDeployCommand` |
| **Cron** (`vibecheck-cleanup`) | hourly `0 * * * *` purge of expired artifacts/jobs + orphan `running` reaping |
| **Executor** | `SubprocessScanExecutor`: neutralized shallow clone (no hooks/LFS/symlinks/submodules, pinned SHA), scrubbed child env, `setrlimit` caps, hard timeouts, process-group kill, guaranteed cleanup |
| **Stores** | `PostgresArtifactStore` (default) + `MemoryArtifactStore` behind the frozen `ArtifactStore` protocol; pluggable for S3/R2 |

## 2. Product surface

- **Pillar A** — `GET /` landing (dark/light, 3 demo repos, trust strip), `GET /{owner}/{repo}` URL-swap (cached 302 → `/r/...`, coalesced or fresh), `GET /jobs/{job_id}` + SSE `/api/jobs/{job_id}/events` with replay, `POST /api/scans` (`{repo_url}`), consuming rate limits + coalescing.
- **Pillar B** — `GET /r/{owner}/{repo}/{short_sha}` 3-tab viewer (report / map / brief), readiness header, lens badges, copy-share / copy-prompt / download `.mmd` / badge markdown / re-scan; `GET /artifacts/...` dual-mode sandbox (`sandbox="allow-scripts"` opaque origin by default, or `ARTIFACT_ORIGIN` subdomain with `frame-ancestors`), strict `nosniff`/`no-referrer`/CSP, `postMessage` clipboard bridge with validation + rate limit; GitHub deep links.
- **Pillar C** — `GET /{owner}/{repo}.md`, `GET /{owner}/{repo}.mmd`, `GET /api/r/.../summary.json`, `GET /badge/{owner}/{repo}.svg` (flat/flat-square, verdict colors, XML escaping, ETag, `max-age=300`).
- **Pillar D** — stateless Streamable HTTP MCP at `POST /mcp`: JSON-RPC 2.0, `initialize` (2025-06-18), `server/discover` (2026-07-28), `tools/list`, `tools/call`, 202 notifications, 405 on GET/DELETE, `Origin` validation (403 mismatch), 64 KB body cap, per-IP rate limit, 32,000-char budget; tools `vibecheck_web_scan`, `vibecheck_web_map`, `vibecheck_web_brief`, `vibecheck_web_trace_flow`.
- **Pillar E** — `/healthz`, `/readyz` (Postgres + Redis), structured redacted JSON logging (wired in web/worker/cleanup), `docker-compose.yml`, multi-stage Dockerfile (Python 3.11 + Node 20 + all 7 scanners, non-root uid 1001), `render.yaml` validated against the Render schema.

## 3. Security invariants verified

- GitHub-only URL gate: raw IPs, private ranges, non-GitHub hosts, userinfo, ports, query/fragment, traversal, encoded separators, `.git` suffix, redirects → rejected.
- Preflight before clone (public, non-empty, size ≤ 100 MB), 300 s bounded metadata cache.
- Neutralized ephemeral clone, env scrubbed (fake `DATABASE_URL` / `REDIS_URL` / `GITHUB_TOKEN` never reach the child), rlimits + timeouts + process-group kill + guaranteed `mkdtemp` cleanup.
- 100% deterministic — no `--ai` invocation in any scan path.
- Sandboxed iframes: `sandbox="allow-scripts"` only (no `allow-same-origin` on same origin); clipboard bridge validates origin/type/size/rate.
- Zero secret leakage across HTML/JSON/Markdown/Mermaid/Badge/MCP (red-team fixtures with AWS-shaped keys).
- Stateless services: state only in Postgres + Key Value.

## 4. Waves, reviews and fixes

- Wave 0: architecture + implementation plan (`docs/plans/v1-architecture.md`, `v1-implementation-plan.md`).
- Wave 1: core infra + security perimeter → review found 4 Important (executor descendant deadline, enqueue failure state, gzip bound, Postgres tests) → fixed → round-2 PASS.
- Wave 2 (parallel): 2A worker/SSE, 2B frontend/sandbox, 2C raw/badge/MCP, 2D packaging/Render/Docker/CI/docs.
- Wave 3A: `app/main.py` wiring, duplicate-route dedupe (jobs router canonical), UI harness alignment.
- Wave 3B red-team: fixed X-Forwarded-For rate-limit bypass, JSON error cache headers, 390px overflow wrap, Docker upstream pin.
- Wave 3C final review: 4 Important (immutable per-SHA summaries, logging wiring, CI+e2e, flaky timing test) → fixed → round-2 **RELEASE READY: yes**.

## 5. Verification (live)

| Check | Result |
|---|---|
| `python3 -m pytest tests -q` | **435 passed, 5 skipped** (skips = Postgres tests needing `TEST_DATABASE_URL`) |
| `python3 -m ruff check .` | All checks passed |
| `python3 -m ruff format --check app tests scripts` | 105 files formatted |
| `python3 scripts/render_validate.py` | render.yaml matches Render schema + v1.0 invariants |
| `docker compose config --quiet` | passed |
| Docker build + smoke (3B) | `id -u` → 1001; 8/8 scanner adapters; container `/healthz` → `{"status":"ok"}` |
| Playwright Chromium (3B) | 0 console errors; 3 sandboxed iframes; clipboard bridge works; contrast ≥4.5; no overflow 1440/390 |
| MCP smoke | discover/initialize/tools/list (4 tools)/tools/call ≤ 32k; Origin 403; GET 405; bad JSON -32700 |
| SSRF red-team | all attacks rejected |

## 6. Render deployment runbook (Blueprint)

1. Push this repo to `github.com/MaxwithU19/vibecheck-web` (not done here).
2. Render dashboard → **New + → Blueprint** → connect the repo → **Apply** (`render.yaml` creates web, worker, keyvalue, postgres, cron).
3. Set env vars in Render (sync:false secrets):
   - `GITHUB_TOKEN` (optional — raises API limit 60 → 5,000/h)
   - `PRIMARY_ORIGIN` (e.g. `https://vibecheck-web.onrender.com`)
   - `ARTIFACT_ORIGIN` (optional custom artifact subdomain; else opaque-origin sandbox)
   - `MCP_ALLOWED_ORIGINS` (comma-separated, defaults to `PRIMARY_ORIGIN`)
   - `VIBECHECK_OFFLINE_DEFAULT=true`, `RATE_FRESH_SCANS_PER_HOUR=5`, `ARTIFACT_TTL_HOURS=24`
   - `VIBECHECK_GIT_REF` (Docker build override; defaults to pinned upstream commit)
4. Predeploy runs `alembic upgrade head` automatically (`preDeployCommand`).
5. Verify: `GET /healthz`, `GET /readyz`, then paste a public GitHub URL into the landing page.

## 7. Residual notes

- Upstream `MaxwithU19/vibecheck` has no `v2.2.1` tag yet — the Dockerfile pins an immutable `v2.2` commit (image reports 2.2.0).
- PostgreSQL tests skip unless `TEST_DATABASE_URL` is set (CI/e2e sets it).
- Live GitHub cloning was not exercised in tests (adversarial local git fixture + fake scanner used).
