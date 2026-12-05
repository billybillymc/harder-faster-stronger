---
name: vuln-review
description: Security vulnerability review of the Bingeclock API (bingeclock-api), the live PHP website (bingeclock-web = GitLab website-v8) and the pre-launch SPA (bingeclock-2026) — dependency CVEs plus code-level security review. Produces a dated report. Use when asked to check Bingeclock for vulnerabilities or run the security review.
---

# Bingeclock vulnerability review

Review scope, in priority order:
- `bingeclock-api/` — FastAPI/Python, the production API. **The local checkout is a stale side branch**: always `git fetch origin main` and review/fix a worktree of `origin/main` (`git worktree add <scratchpad>/api-main origin/main`), never the local tree.
- `bingeclock-web/` — the **live** website (PHP + vanilla-JS bundles) at www.bingeclock.com; GitLab project `bingeclock/website-v8`. The local checkout tracks main — pull before reviewing.
- `bingeclock-2026/` — the Vite/React SPA rebuild, **not deployed yet**; GitLab `bingeclock/bingeclock-2026` (no CI). Review before any launch; between launches a dependency audit is enough unless its code changed.

Reusable tools live in `C:\side\harder-faster-stronger` (osv_scan.py, etc. — see its README). Steps 1–3 are independent: run them in parallel.

## 1. Dependency CVE scan

**Python (API):** `python -I osv_scan.py <requirements.txt from the main worktree>` — queries OSV.dev (PyPI ecosystem), fetches advisory details, prints JSON (packages → advisories, severity, fixed versions).

**npm (SPA):** `npm audit --json` in `bingeclock-2026/`. Only react/react-dom/react-router-dom ship; the rest is dev tooling, report separately.

**PHP site:** no composer manifest — its exposure is the PHP runtime (docker `php:8.3-fpm`, baked php.ini; see the 2026-10-21 hardening) and its JS, which has no package manifest either. Check the PHP image tag/digest against recent PHP CVEs.

## 2. Latest-advisory web check

Web search recent advisories the databases may lag on: FastAPI/Starlette, python-multipart, aiohttp, PyJWT, Pillow, urllib3/requests, mysql-connector/PyMySQL, redis-py, uvicorn/gunicorn; PHP 8.3; React/react-router/Vite; nginx; Node (pinned per the 2026-10 CVE work). Compare against the pinned versions. Note: deployed nginx/Node versions live on the box, not in the repos — flag for a server-side check rather than guessing.

## 3. Code-level security review

Spawn parallel read-only review agents, one per codebase in scope:

**API (`api-main` worktree):** auth/JWT (mobile Bearer flow), SQL injection (values must be parameterized; identifiers allowlisted), authorization gaps (member data is never public — see the ratings lesson), SSRF, committed secrets, CORS, rate limits on wall-exempt routes. Rate limiting must key on `services/security.client_ip()` (CF-Connecting-IP), never raw X-Forwarded-For. `/login/oauth` must verify the signed Google credential — regression-check this every round.

**PHP site (`bingeclock-web`):** SQL injection in the PHP (mysqli/PDO usage), XSS (echo of user data without htmlspecialchars; the JS bundles' innerHTML usage), auth/session handling, file upload/include paths, secrets in config, the `extension/` and `src/js/` bundles.

**SPA (`bingeclock-2026/src`):** XSS (every dangerouslySetInnerHTML goes through the DOMPurify-allowlisted `Html` component; hrefs from API data go through `safeUrl()`), token handling, nginx.conf headers (CSP is Report-Only until tuned).

Agents report file:line, severity, concrete exploit scenario; verify reachability before reporting; also list clean areas checked.

## 4. Report

Dated markdown report at `C:\bingeclock_whole\security-reports\vuln-report-YYYY-MM-DD.md`: executive summary, dependency CVEs, latest advisories vs pins, code findings by severity, prioritized fix list. **Diff against the newest previous report in that folder**: what's new, what's resolved, what's still open (its §6 remediation log is the baseline).

Report only — fixes are a separate decision. When fixing: website/client changes that the API depends on deploy first (e.g. the OAuth credential ordering); merge-to-main is what deploys api and website-v8; never run pipelines by hand.
