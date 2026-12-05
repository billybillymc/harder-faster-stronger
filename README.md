# harder-faster-stronger — Bingeclock security-review toolkit

The tools behind the `/vuln-review` loop (task definition: `vuln-review-SKILL.md` here;
the live copy Claude Code runs is `C:\bingeclock_whole\.claude\skills\vuln-review\SKILL.md`).
Reports land in `C:\bingeclock_whole\security-reports\`, one dated file per run, each
diffed against the previous one.

## Tools

### osv_scan.py — Python dependency CVE scan
```
python -I osv_scan.py <path\to\requirements.txt> > osv_full.json
```
Parses `name==version` pins, batch-queries OSV.dev (PyPI ecosystem), then pulls each
advisory's details. Stdout: JSON mapping `package==version` → advisories (id, CVE
aliases, summary, CVSS, fixed versions). Stderr: scan totals. No pip install needed —
plain urllib against api.osv.dev. Scan the **origin/main** requirements, not the local
checkout's (the local bingeclock-api tree is a stale side branch; use a worktree).

### xff_sweep.py — client-IP refactor sweep (historical, reusable)
```
python -I xff_sweep.py <repo-root>
```
Rewrites every `request.headers.get("x-forwarded-for", "").split(",")[0].strip()` into
`client_ip(request)` and inserts the `from services.security import client_ip` import
(paren-aware: it won't land inside a multi-line import). Used 2026-12-05 to fix the
spoofable rate-limit keying (56 sites, 33 files). Keep for new code that regresses;
grep `x-forwarded-for` in review instead of trusting memory.

### Not scripts, but part of the loop
- **npm audit** (`bingeclock-2026/`): `npm audit --json`; prod deps are only
  react/react-dom/react-router-dom.
- **Review agents**: parallel read-only subagents per codebase (API worktree,
  bingeclock-web PHP, SPA) — briefs live in the SKILL.md.
- **Web advisory check**: searches for stack advisories newer than the databases
  (nginx, Node, PHP, FastAPI/Starlette, React/Vite).
- **glab**: MRs + merges (merge-to-main deploys api and website-v8; never run
  pipelines by hand). Smoke-test API dep bumps in a venv before merging:
  install → `pip check` → `import main` with dummy `JWT_SECRET_KEY` → TestClient
  probes of `/api/login/oauth` (expect 401 for unverified bodies).

## Ground truth that keeps the loop honest (as of 2026-12-05)
- Live site = PHP `website-v8` (local `bingeclock-web`). `bingeclock-2026` SPA is
  **not deployed**; repo exists without CI.
- Local `bingeclock-api` checkout ≠ main. Always review a fresh worktree of origin/main.
- `/login/oauth` must verify the signed Google credential; rate limits must key on
  `client_ip()` — regression-check both every round.
- First report + remediation log: `security-reports\vuln-report-2026-12-04.md` §6.
