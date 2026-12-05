# SECURITY-NOTES.md — Bingeclock (example of the per-project notes file)

This is the per-project ground-truth file the `vuln-review` skill reads first.
Keep one like it at the root of (or beside) each reviewed project. As of
2026-12-05 for Bingeclock; also serves as the template for other projects.

## Scope & canonical sources
- `bingeclock-api/` — FastAPI/Python, the production API. **The local checkout
  is a stale side branch**: always `git fetch origin main` and review/fix a
  worktree of `origin/main` (`git worktree add <scratchpad>/api-main origin/main`),
  never the local tree. Scan the origin/main `requirements.txt`, not the local one.
- `bingeclock-web/` — the **live** website (PHP + vanilla-JS bundles) at
  www.bingeclock.com; GitLab project `bingeclock/website-v8`. Local checkout
  tracks main — pull before reviewing.
- `bingeclock-2026/` — Vite/React SPA rebuild, **not deployed**; GitLab
  `bingeclock/bingeclock-2026` (no CI). Full review before any launch; between
  launches a dependency audit is enough unless its code changed.

## Deploy mechanics
- Merge-to-main deploys `api` and `website-v8`. **Never run pipelines by hand.**
- Website/client changes the API depends on deploy first (e.g. the OAuth
  credential ordering).
- Smoke-test API dependency bumps in a venv before merging: install →
  `pip check` → `import main` with dummy `JWT_SECRET_KEY` → TestClient probes
  of `/api/login/oauth` (expect 401 for unverified bodies).
- Deployed nginx/Node/PHP versions live on the box, not in the repos — flag
  for a server-side check. PHP runtime: docker `php:8.3-fpm`, baked php.ini
  (2026-10-21 hardening). Node pinned per the 2026-10 CVE work.

## Regression-check items (every round)
- `/login/oauth` must verify the signed Google credential — decoding is not
  verifying.
- Rate limits must key on `services/security.client_ip()` (CF-Connecting-IP),
  never raw X-Forwarded-For. The 2026-12-05 sweep fixed 56 sites in 33 files
  (`xff_sweep.py`); grep for regressions instead of trusting memory.
- Member data is never public (the ratings lesson) — authorization check on
  every member-data endpoint.
- SPA: every `dangerouslySetInnerHTML` goes through the DOMPurify-allowlisted
  `Html` component; hrefs from API data go through `safeUrl()`; nginx.conf CSP
  is Report-Only until tuned.
- SPA prod deps are only react/react-dom/react-router-dom; report dev tooling
  separately.

## Reports
- Reports dir: `C:\bingeclock_whole\security-reports\`, one dated file per
  run, each diffed against the previous one.
- First report + remediation log: `vuln-report-2026-12-04.md` §6 (the baseline).
