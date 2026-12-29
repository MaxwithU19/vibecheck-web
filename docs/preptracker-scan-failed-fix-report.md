# vibecheck-web — Incident Report: `SCAN_FAILED` on PrepTracker (fixed)

**Date:** 2026-12-29
**Live URL:** https://vibecheck-web-p2ll.onrender.com
**Target:** https://github.com/manav4u/PrepTracker (commit `f5b2ab2`)
**Status:** **fixed and verified live**

---

## 1. Symptom

On the live deployment, scanning `manav4u/PrepTracker` failed at the `scanning` stage:

```
manav4u/PrepTracker@f5b2ab2
Scan command failed.  (status: failed)
Preflight → Cloning → Scanning → failed (SCAN_FAILED)
```

Repos without `fix_now` findings (e.g. `MaxwithU19/vibecheck`, 0 fix-now) scanned fine.

## 2. Root cause

`vibecheck scan` exits with **exit code 1** when at least one finding meets the configured
`--fail-on` threshold (default: `fix_now`) — this is the CLI's documented "threshold met"
signal, not an error (operational errors are exit code 2).

`SubprocessScanExecutor` treats any non-zero return code as a failed command:

```python
if command.returncode != 0:
    raise ScanExecutionError("SCAN_FAILED", ...)
```

`PrepTracker` has **1 fix-now finding**, so `vibecheck scan` exited 1 → the executor raised
`SCAN_FAILED`, even though `scan.json` / `report.html` were validly produced.

The executor never passed `--fail-on`, so it silently inherited `fix_now`.

## 3. Fix

**Commit `5c81a54` — `fix: pass --fail-on none so fix-now findings do not fail the scan`**

- `app/executor/subprocess.py`: the scan command now includes `--fail-on none`
  (`vibecheck scan <repo> --offline --fail-on none --lens all --json … --out … --prompt-bundle … --no-cache`).
  With `--fail-on none` the CLI exits 0 regardless of findings; actual errors still exit 2.
- Regression test in `tests/unit/test_subprocess_executor.py`:
  - fake scanner mode `scan-exit-1` exits 1 unless `--fail-on none` is in argv;
  - asserts the scan completes (`ScanJobStatus.COMPLETE`);
  - exact-argv test updated to assert `--fail-on none` is passed.

**Commit `6f8c98c` — `obs: log failing scan command returncode and stderr tail`**

- If a command still fails, the worker logs (redacted) `stage`, `returncode`, and a
  600-char stderr tail — makes future scan failures diagnosable from Render logs.

## 4. Live verification

After the deploy reached live (web + worker, commit `6f8c98c`):

| Step | Result |
|---|---|
| `POST /api/scans` → `manav4u/PrepTracker` | 202 queued |
| SSE stream | `preflight → cloning → scanning (29 s) → mapping → briefing → saving → complete` |
| Result page `/r/manav4u/PrepTracker/f5b2ab2` | 200 |
| `summary.json` | verdict **do_not_deploy** · 82 findings (1 fix-now, 72 fix-soon, 9 minor) |
| Lens scores | reliability 90 · boundaries 100 · architecture 76 · ops 100 |
| `MaxwithU19/vibecheck` re-scan (earlier) | still complete (0 fix-now) |

Note: 29 s for the `scan` stage on the 1-CPU `1c-2g` worker (PrepTracker is 1,162 files);
the configured `SCAN_DEADLINE_SECONDS=120` covers scan + concurrent map/brief.

## 5. Timeline

1. User opens live `/r/...` job page → `Scan command failed.` (`SCAN_FAILED`).
2. Inspected executor args: `--fail-on` absent → default `fix_now` → exit code 1 treated as failure.
3. Reproduced locally: `vibecheck scan <PrepTracker> --offline --fail-on none --lens all …` → exit 0; without `--fail-on none` → exit 1.
4. Patched executor + added regression test; pushed → auto-deploy to Render.
5. Added redacted stderr logging for future diagnostics; deployed.
6. Re-ran PrepTracker live → completed end-to-end.

## 6. Code changes

```
5c81a54 fix: pass --fail-on none so fix-now findings do not fail the scan
6f8c98c obs: log failing scan command returncode and stderr tail
```

- `app/executor/subprocess.py`
- `tests/unit/test_subprocess_executor.py`

## 7. Lessons

- Treat threshold exit codes (1) as data, never as failure — the executor should explicitly
  pin `--fail-on none` instead of relying on CLI defaults.
- Always log a bounded, redacted stderr tail for non-zero child commands (added).
- Regression tests should simulate "findings present" (exit 1) as a normal outcome.
