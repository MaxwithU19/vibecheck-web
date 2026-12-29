# vibecheck-web — Production Launch & Deployment Report

**Date:** 2026-12-29
**Live URL:** https://vibecheck-web-p2ll.onrender.com
**Repo:** https://github.com/MaxwithU19/vibecheck-web (`main` @ `e41bbe8`)
**Status:** **LAUNCH LIVE: yes**

---

## 1. Deployment topology (Render Blueprint)

| Resource | Type | Plan | Status |
|---|---|---|---|
| `vibecheck-web-p2ll` | Web (Docker) | 0.5c-512mb | Running |
| `vibecheck-worker-p2ll` | Background worker | 1c-2g | Available |
| `vibecheck-cleanup-p2ll` | Cron (`0 * * * *`) | 0.5c-512mb | Idle |
| `vibecheck-db-p2ll` | Postgres 16 | basic-256mb | Available |
| `vibecheck-kv-p2ll` | Key Value | free | Available |

Only the web service is "running" — the worker is an available background worker, the cron
idles between hourly runs, and Postgres/KV are managed datastores. (A single 12c-32g instance
would still need Postgres + KV and cost far more; the worker only needs 1c-2g.)

Blueprint: `render.yaml` (validated by `scripts/render_validate.py`).
Env: `GITHUB_TOKEN` (sync:false), `PRIMARY_ORIGIN` / `MCP_ALLOWED_ORIGINS`
= `https://vibecheck-web-p2ll.onrender.com`, `ARTIFACT_ORIGIN` empty (opaque-origin sandbox),
`TRUSTED_PROXY_HOPS=1`, `SCAN_DEADLINE_SECONDS=120`.

## 2. Production issues found and fixed during launch

| Issue | Symptom | Fix (commit) |
|---|---|---|
| Render `dockerCommand` **replaces** ENTRYPOINT | exit 128 before uvicorn starts | full entrypoint path `b1061a5` |
| Worker OOM (512 MiB) | worker restarted mid-scan (`oomKilled 512Mi`) | worker plan → `1c-2g` (`1b07b8d`) |
| 60 s scan deadline too tight on 1 CPU | `SCAN_TIMEOUT` during brief | deadline configurable up to 120 s (`fcd505d`) |
| Stale queued job after worker restart | coalescing returns dead job forever | cleanup reaps queued jobs older than 10 min (`2fab23e`) |
| CSP `frame-ancestors` old host | iframe blocked | web `PRIMARY_ORIGIN`/`MCP_ALLOWED_ORIGINS` set to assigned hostname (`7591d0e`) |
| `preDeployCommand` failed with empty origins | alembic validation error | origins set explicitly in web env (`7591d0e`) |

## 3. Live production smoke test — all PASS

| Check | Result |
|---|---|
| `GET /healthz` | 200 `{"status":"ok"}` |
| `GET /readyz` | 200 `postgres: ok`, `redis: ok` |
| `POST /api/scans` (MaxwithU19/vibecheck) | 202 → SSE `preflight → cloning → scanning → mapping → briefing → saving → complete` |
| `GET /api/r/.../summary.json` | 200 — `fix_before_launch`, 15 findings, lens 100×4 |
| `GET /r/MaxwithU19/vibecheck/a40cf4f` | 200 — 3 iframes `sandbox="allow-scripts"`, 0 `allow-same-origin` |
| `GET /artifacts/.../{report,map,brief}.html` | 200 (50 KB / 402 KB / 110 KB) + CSP, `nosniff`, `no-referrer` |
| `GET /badge/MaxwithU19/vibecheck.svg` | 200 `image/svg+xml`, ETag, `max-age=300` |
| `GET /MaxwithU19/vibecheck.md` / `.mmd` | 200 markdown (28.8 KB) / `flowchart LR` |
| Cache-hit `GET /MaxwithU19/vibecheck` | **302** → `/r/.../a40cf4f` in 0.29 s |
| `POST /mcp` discover / initialize / tools/list | 200 — 4 tools |
| `POST /mcp` `tools/call vibecheck_web_scan` | 200 — 16,427 chars (≤32k) |
| `POST /mcp` evil Origin → 403; `GET /mcp` → 405 | PASS |
| Playwright live (landing + viewer, 1440/390) | 0 console errors; 3 tabs; no overflow |

## 4. Cross-links into `/root/vibecheck`

- README top: live badge, **"Try it now — zero install"** link, URL-swap trick, hosted MCP URL.
- Commit `3bbb7fc` (merge of `release/launch-prep`, includes README `ab9dc4b`) — pushed to
  `MaxwithU19/vibecheck` main.
- `pytest tests -q` → 1275 passed, 1 skipped; `ruff check src tests` clean.
- Launch copy: `/root/vibecheck-web/docs/LAUNCH_POSTS.md` (Show HN, Reddit, X/LinkedIn).

## 5. URLs

- Scanner: https://vibecheck-web-p2ll.onrender.com
- URL-swap: https://vibecheck-web-p2ll.onrender.com/&lt;owner&gt;/&lt;repo&gt;
- Badge: https://vibecheck-web-p2ll.onrender.com/badge/MaxwithU19/vibecheck.svg
- MCP: https://vibecheck-web-p2ll.onrender.com/mcp
- Dashboards: Render Blueprint `vibecheck-web`, GitHub `MaxwithU19/vibecheck-web`
