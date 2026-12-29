# VibeCheck Launch Posts

Live scanner: **https://vibecheck-web-p2ll.onrender.com**
Hosted MCP: **https://vibecheck-web-p2ll.onrender.com/mcp**
Repo: **https://github.com/MaxwithU19/vibecheck** · **https://github.com/MaxwithU19/vibecheck-web**
Interactive demos: https://maxwithu19.github.io/vibecheck/

---

## Show HN

**Title:** VibeCheck – read-only security, architecture map & interview brief for AI-written repos

**Comment:**

I built VibeCheck after noticing that "vibe-coded" projects tend to share the same failure
modes: leaked keys, hallucinated packages, open Firebase rules, missing Row Level Security,
unauthenticated LLM routes, and – worst of all – coding agents that "fix" a finding by adding
`# noqa` or `except Exception: pass`.

What it does:

- **14 built-in checks + 7 external scanners** (Ruff, Bandit, pip-audit, Semgrep, Gitleaks,
  ESLint, npm audit). The core is deterministic and offline-capable; every finding explains
  what is wrong, what could happen, and gives you a fix prompt for your assistant.
- **`vibecheck verify`** — anti-cheat. It classifies findings as FIXED / STILL_OPEN / NEW /
  CHEATED and detects newly added suppressions, swallowed exceptions, test sabotage, and
  moved secrets.
- **`vibecheck map`** — a deterministic `RepoGraph` (2.1) of your app: swimlanes, request
  flows, cycles, reading order, a risk heatmap and an interactive single-file HTML explorer.
- **`vibecheck brief`** — an offline interview study deck: 30-second pitch, guided reading
  tour, and grounded questions with model answers and honest gap notes.
- **Hosted web scanner** — paste a public GitHub URL at
  https://vibecheck-web-p2ll.onrender.com and get the report, map and brief in ~1–2 minutes,
  plus a README badge, `.md`/`.mmd` exports and a **Streamable HTTP MCP** endpoint
  (`https://vibecheck-web-p2ll.onrender.com/mcp`) for agents.

It is strictly read-only: it never runs your code, never installs your dependencies, and
never writes inside the repo. The hosted version scans only public GitHub repositories via a
GitHub-only URL gate (no SSRF) in a neutralized, secret-scrubbed subprocess, and serves the
result HTML inside opaque-origin sandboxed iframes.

Self-scan is clean (`vibecheck scan . --offline` → 0 fix-now / 0 fix-soon) and its own
architecture lens passes at 100.

Happy to hear what checks are missing.

---

## Reddit

### r/vibecoding

**Title:** I built a read-only scanner that catches the stuff AI coding agents leave behind (and catches agents "fixing" it with `# noqa`)

AI written code fails in predictable ways: hardcoded keys, packages that don't exist, open
Firebase rules, tables without RLS, unauthenticated AI routes, swallowed exceptions. Then the
agent "fixes" it by slapping on an `eslint-disable`.

So I built **VibeCheck** (open source, Python):

- `vibecheck scan .` → plain-English findings, readiness verdict (`READY TO SHIP` /
  `FIX BEFORE LAUNCH` / `DO NOT DEPLOY`), SARIF/JSON/HTML/prompt-bundle outputs.
- `vibecheck verify` → catches cheats: new suppressions, swallowed exceptions, skipped tests,
  secrets moved to another file → flags them CHEATED.
- `vibecheck map .` → interactive architecture map of the repo (flows, cycles, risk heatmap).
- `vibecheck brief` → a study deck so you can actually explain what you (or the agent) built.

There's a hosted version for public GitHub repos if you don't want to install anything:
https://vibecheck-web-p2ll.onrender.com — paste a repo URL, or swap the host:
`https://vibecheck-web-p2ll.onrender.com/<owner>/<repo>`.
It also exposes MCP at `/mcp` so agents can scan a repo in one call.

Read-only: never runs your code, never installs deps. Everything works offline locally.

Try it on your own project and tell me what it flags.

---

### r/LocalLLaMA / r/Python (adapt the intro line to the sub)

**Title:** VibeCheck: deterministic checks + MCP for repos written with LLM coding agents

I put together a local-first tool for auditing code produced by AI agents:

- deterministic core, works offline (`--offline` = zero outbound requests)
- 14 built-in checks (secrets, slopsquatting, Firebase/Supabase RLS, unprotected routes, auth
  traps, deploy config) + external scanners when available
- `verify` anti-cheat: FIXED / STILL_OPEN / NEW / CHEATED + suppression / swallowed-exception
  / test-sabotage / moved-secret detectors
- deterministic `RepoGraph` with an interactive HTML map and a study-brief interview deck
- MCP server locally (`vibecheck mcp`) and a hosted Streamable HTTP endpoint
  (`https://vibecheck-web-p2ll.onrender.com/mcp`)

Self-scan: 0 fix-now / 0 fix-soon, own architecture lens 100.

Repo: https://github.com/MaxwithU19/vibecheck
Hosted scanner: https://vibecheck-web-p2ll.onrender.com

---

## X / LinkedIn thread

**1/4** I built VibeCheck — a read-only scanner for AI-written ("vibe-coded") projects.
Paste a public GitHub URL at https://vibecheck-web-p2ll.onrender.com and get a report,
architecture map, and interview brief in ~2 minutes. Badge + MCP included. 🧵

**2/4** Ordinary linters miss what AI code gets wrong: leaked keys, hallucinated packages
("slopsquatting"), open Firebase rules, tables without RLS, unauthenticated LLM routes.
VibeCheck has 14 built-in checks + 7 external scanners, all explained in plain English —
offline-capable and strictly read-only.

**3/4** The killer feature: `vibecheck verify`. When an AI agent "fixes" a finding with
`# noqa`, `except Exception: pass`, or by deleting the test, verify flags it CHEATED.
Plus `vibecheck map` (RepoGraph + risk heatmap) and `vibecheck brief` (study deck).

**4/4** Try it: https://vibecheck-web-p2ll.onrender.com/<owner>/<repo>
(or swap github.com for the host). Hosted Streamable HTTP MCP:
https://vibecheck-web-p2ll.onrender.com/mcp
Code: https://github.com/MaxwithU19/vibecheck

---

## LinkedIn (short)

I built **VibeCheck** — a read-only security, verification and deployment-readiness scanner
for AI-written code. It combines 14 built-in checks with 7 external scanners, adds an
anti-cheat `verify` command (catches `# noqa`-style "fixes", swallowed exceptions, skipped
tests and moved secrets), and turns a repo into an interactive architecture map and a
study brief for interviews.

There's a hosted version for public GitHub repos: https://vibecheck-web-p2ll.onrender.com
— with a README badge service and a hosted Streamable HTTP MCP endpoint for coding agents.
Everything is open source and also runs fully offline locally.
