# vibecheck-web — Production Deploy, Live Smoke Test & Launch Wiring (Full Report)

**Date:** 2026-12-29
**Live URL:** https://vibecheck-web-p2ll.onrender.com
**GitHub:** https://github.com/MaxwithU19/vibecheck-web · https://github.com/MaxwithU19/vibecheck
**Verdict:** **LAUNCH LIVE: yes**

> Credentials note: the GitHub PAT and Render API key were supplied interactively by the
> owner and used only in memory for API calls/pushes. They are not written to any file,
> commit, log, or document. Rotate them after launch.

---

## 0. One-line summary

With the provided GitHub PAT and Render API key, the repo was pushed to a new GitHub
repository, a Render Blueprint was created and approved via the Render API (Postgres, Key
Value, web, worker, hourly cleanup cron), the live URL was verified end-to-end (including a
real scan of `MaxwithU19/vibecheck` and `manav4u/PrepTracker`), the deployment bugs found
along the way were fixed (7 commits) and the live scanner was linked back into the
`vibecheck` README with launch copy prepared.

---

## 1. Phase 1 — GitHub publish (PAT)

| Step | Result |
|---|---|
| Token identity check | `GET /user` → 200, login **MaxwithU19** |
| Existing repo check | `GET /repos/MaxwithU19/vibecheck-web` → 404 (absent) |
| Create repo | `POST /user/repos` → **201**, `MaxwithU19/vibecheck-web`, public, description set |
| Push `main` | `main → main` (fast-forward), all commits pushed |
| Topics | `vibecoding, security, mcp, fastapi, render, static-analysis, codebase-visualization` |
| Remote | `origin = https://github.com/MaxwithU19/vibecheck-web.git` |

Preflight: branch `main`, clean tree, `scripts/render_validate.py` PASS, only one
`sync: false` env var in `render.yaml` (`GITHUB_TOKEN`).

---

## 2. Phase 2 — Render Blueprint (API key)

Owner: `tea-dcq1cccipgvc73cli4mg` (`My Workspace`, email `vibecheck@manav4u.ggff.net`).

| Step | Result |
|---|---|
| `POST /v1/blueprints` | **201** — blueprint `exs-dcq1hi59el5s73fg2jt0`, `status: created`, `planningOutcome: planned` |
| `POST /v1/blueprints/{id}/approve` (with `manualEnvVars` → `GITHUB_TOKEN` for web) | **200** — sync `exe-dcq1hi59el5s73fg2kb0` running |
| Sync `in_sync` | all 5 resources created |
| Web URL assigned | `https://vibecheck-web-p2ll.onrender.com` (suffixed; origins updated accordingly) |

### Resources created

| Resource | ID | Plan | Role |
|---|---|---|---|
| `vibecheck-web-p2ll` | `srv-dcq1ifflot8c73ep5tpg` | 0.5c-512mb | FastAPI web |
| `vibecheck-worker-p2ll` | `srv-dcq1ifflot8c73ep5tm0` | **1c-2g** | Taskiq worker (stream broker) |
| `vibecheck-cleanup-p2ll` | `crn-dcq1ifflot8c73ep5tog` | 0.5c-512mb | Cron `0 * * * *` |
| `vibecheck-db-p2ll` | `dpg-dcq1hvnlot8c73ep4fp0-a` | basic-256mb | Postgres 16 |
| `vibecheck-kv-p2ll` | `red-dcq1hvnlot8c73ep4fa0` | free | Key Value (Redis) |

Env (web): `GITHUB_TOKEN` (sync:false), `DATABASE_URL`/`REDIS_URL` from the two datastores,
`PRIMARY_ORIGIN`/`MCP_ALLOWED_ORIGINS` = `https://vibecheck-web-p2ll.onrender.com`,
`ARTIFACT_ORIGIN` empty (opaque-origin sandbox), `TRUSTED_PROXY_HOPS=1`,
`SCAN_DEADLINE_SECONDS=120`, `IP_HASH_SECRET` generated, `RATE_FRESH_SCANS_PER_HOUR=5`,
`ARTIFACT_TTL_HOURS=24`, `VIBECHECK_OFFLINE_DEFAULT=true`.

---

## 3. Deploy issues found & fixed (all pushed, auto-deployed)

| # | Symptom | Root cause | Fix (commit) |
|---|---|---|---|
| 1 | Deploy `Exited with status 128`, no app logs | Render's `dockerCommand` **replaces** ENTRYPOINT → it tried to exec `web` | full entrypoint path `/usr/local/bin/vibecheck-entrypoint web|worker|cleanup` (`b1061a5`) |
| 2 | Worker restarted mid-scan (`oomKilled 512Mi`) | 512 MB worker OOM on the full multi-scanner run | worker plan → `1c-2g` (`1b07b8d`) |
| 3 | `SCAN_TIMEOUT` on 1-CPU worker | scan+map+brief needs ~65 s; 60 s cap | `SCAN_DEADLINE_SECONDS` configurable up to 120 (`fcd505d`) |
| 4 | Scan stuck forever after worker restart | a `queued` job record was orphaned (lock/coalescing kept returning it) | cleanup now reaps stale `queued` jobs >10 min (`2fab23e`) |
| 5 | Viewer iframes blocked by CSP | artifact `frame-ancestors` used old host | web origins set to the assigned hostname (`7591d0e`, after `ae2330c` empty-origin attempt broke preDeploy) |
| 6 | **`SCAN_FAILED` on any repo with fix-now findings** (e.g. PrepTracker) | `vibecheck scan` exits 1 when findings ≥ `--fail-on` (default fix_now); executor treated exit 1 as failure | pass `--fail-on none` to the scan command (`5c81a54`) + regression test |
| 7 | (diagnostics) failing command not visible in logs | no stderr logging | log redacted stage + returncode + stderr tail (`6f8c98c`) |

Also from the earlier live-verification pass: worker `RLIMIT_AS` 1 GiB→8 GiB (V8/Go OOM),
`RLIMIT_NPROC` 64→512 (gitleaks `newosproc`), concurrent map+brief, summary mapping fix,
output-leak guard narrowing (`3b3b390`, `5f7047c`).

---

## 4. Phase 3 — Live production smoke (all PASS)

### Health
- `GET /healthz` → **200** `{"status":"ok"}` (3.5 ms)
- `GET /readyz` → **200** `{"status":"ready","postgres":"ok","redis":"ok"}`

### Real scan — `MaxwithU19/vibecheck`
- `POST /api/scans` → 202 queued → SSE `preflight → cloning → scanning → mapping → briefing → saving → complete`
- `/r/MaxwithU19/vibecheck/a40cf4f` → **200**; 3 iframes `sandbox="allow-scripts"`, 0 `allow-same-origin`
- `/api/r/.../summary.json` → `fix_before_launch`, 15 findings, lens 100×4
- artifacts `report.html` (50 KB) / `map.html` (402 KB) / `brief.html` (110 KB) → 200 with
  `content-security-policy`, `x-content-type-options: nosniff`, `referrer-policy: no-referrer`
- `/badge/MaxwithU19/vibecheck.svg` → 200 `image/svg+xml`, ETag, `max-age=300`
- `/{repo}.md` → 200 (28.8 KB markdown); `/{repo}.mmd` → 200 (`flowchart LR`)
- cache-hit `GET /MaxwithU19/vibecheck` → **302** `/r/.../a40cf4f` in 0.29 s

### Real scan — `manav4u/PrepTracker` (after the `--fail-on none` fix)
- SSE → `preflight → cloning → scanning (29 s) → mapping → briefing → saving → complete`
- `/r/manav4u/PrepTracker/f5b2ab2` → 200
- summary → **do_not_deploy**, 82 findings (1 fix-now, 72 fix-soon, 9 minor);
  lenses reliability 90 · boundaries 100 · architecture 76 · ops 100

### Hosted Streamable HTTP MCP (`POST /mcp`)
- `server/discover` → 200 · `initialize` → 200 · `tools/list` → 200 (4 tools:
  `vibecheck_web_scan`, `vibecheck_web_map`, `vibecheck_web_brief`, `vibecheck_web_trace_flow`)
- `tools/call vibecheck_web_scan` → 200, **16,427 chars** (≤ 32,000)
- `Origin: https://evil.example` → **403**; `GET /mcp` → **405**; notification → 202

### Playwright live UI
- landing + viewer: **0 console/page errors**, 3 tabs, no horizontal overflow at 1440 px and 390 px

---

## 5. Phase 4 — Cross-links & launch pack

- `/root/vibecheck/README.md` (commit `3bbb7fc`, pushed): live badge
  `https://vibecheck-web-p2ll.onrender.com/badge/MaxwithU19/vibecheck.svg`, "Try it now — zero
  install" link, URL-swap trick (`/<owner>/<repo>`), hosted MCP URL.
- `/root/vibecheck-web/docs/LAUNCH_POSTS.md` — Show HN, Reddit (r/vibecoding, r/LocalLLaMA,
  r/Python), X/LinkedIn thread.

---

## 6. Key URLs

- App: https://vibecheck-web-p2ll.onrender.com
- URL-swap: https://vibecheck-web-p2ll.onrender.com/&lt;owner&gt;/&lt;repo&gt;
- Badge: https://vibecheck-web-p2ll.onrender.com/badge/MaxwithU19/vibecheck.svg
- MCP: https://vibecheck-web-p2ll.onrender.com/mcp

## 7. Commits (vibecheck-web, deployment window)

```
5c81a54 fix: pass --fail-on none so fix-now findings do not fail the scan
6f8c98c obs: log failing scan command returncode and stderr tail
7591d0e fix: point web origins at assigned Render hostname
ae2330c fix: derive PRIMARY_ORIGIN/MCP_ALLOWED_ORIGINS from RENDER_EXTERNAL_URL on web
2fab23e fix: reap stale queued jobs in cleanup (worker restart orphan)
fcd505d fix: allow 120s scan deadline for 1-CPU Render worker
1b07b8d fix: raise worker plan to 1c-2g (512MB OOM during full scan)
b1061a5 fix: use full entrypoint path in Render dockerCommand (Render replaces ENTRYPOINT)
```

`/root/vibecheck` main: `3bbb7fc` (launch prep + README badge/live link).

## 8. Final scorecard

| Item | Status |
|---|---|
| GitHub push `MaxwithU19/vibecheck-web` | ✅ |
| Render Blueprint (5 resources) | ✅ live |
| `/healthz` , `/readyz` | ✅ 200 |
| Live scan MaxwithU19/vibecheck | ✅ complete |
| Live scan manav4u/PrepTracker | ✅ complete (after fix) |
| Viewer sandbox + CSP + artifacts | ✅ |
| Badge / .md / .mmd / summary.json | ✅ 200 |
| MCP 4 tools + Origin 403 + GET 405 | ✅ |
| Cache-hit 302 | ✅ 0.29 s |
| Playwright live | ✅ 0 errors |
| `vibecheck` README cross-link | ✅ `3bbb7fc` |
| **LAUNCH LIVE** | **yes** |
