---
name: vuln-review
description: Security vulnerability review of any codebase — multi-ecosystem dependency CVEs, automated pattern/secret scans, and code-level review by parallel agents. Produces a dated report diffed against the previous run. Use when asked to check a project for vulnerabilities or run the security review.
---

# Vulnerability review (any codebase)

Target: the path(s) the user names; otherwise the current repo. Several
codebases (API + website + SPA, etc.) are reviewed in the same run, each
in scope-priority order: production first, live-but-legacy second,
pre-launch last.

**Project notes first.** If a target contains `SECURITY-NOTES.md` (or the
report directory from a previous run), read it before anything else. It holds
the ground truth that keeps the loop honest: which checkout/branch is
canonical (review `origin/main` in a fresh worktree if the local tree is
stale), what is actually deployed, deploy mechanics (what merging triggers;
whether pipelines may be run by hand), known accepted risks, and
regression-check items from past findings. If none exists, reconstruct those
facts by asking/inspecting, and write one at the end of the run.

Tools live in `C:\side\harder-faster-stronger` (stdlib-only, run with
`python -I`; see its README). **Steps 0, 1 and 3 are one command per target:**

```
python -I scan.py <target-root> --out <reports-dir>/scan-YYYY-MM-DD-<target>.json \
       --baseline <previous scan json if any>
```

It emits unified JSON (stack discovery + dependency CVEs + pattern + secret
findings, each with a stable fingerprint) and, with `--baseline`, a
new/resolved/still-open diff. Accepted risks live in the target's
`.scanignore.json` (fingerprint + reason) — review the suppressed list each
run rather than re-litigating it. Steps 2 and 3b run in parallel with it.

## 0. Stack discovery

`scan.py` output's `stack` section: languages, frameworks, manifests,
Dockerfile base images, web configs, CI. This drives which advisories to
check (step 2) and which agent briefs apply (step 4). `--discover-only`
gives just this.

## 1. Dependency CVE scan

- Included in `scan.py` (source `dependency` in the unified JSON); standalone:
  `python -I osv_scan.py <target-root>` — auto-discovers manifests
  (requirements/poetry/Pipfile, package-lock/yarn, composer.lock,
  Gemfile.lock, go.mod, Cargo.lock) and queries OSV.dev across ecosystems.
- Where the native auditor exists and the toolchain is installed, also run it
  (`npm audit --json`, `composer audit`, `pip-audit`, `cargo audit`) — it sees
  resolution context OSV queries don't. Separate production deps from dev
  tooling in the report.
- No manifest (plain PHP sites, vendored JS)? The exposure is the runtime and
  the vendored files: note runtime image tags/digests (Dockerfile `FROM`) and
  check them against recent CVEs; identify vendored libs by header comments
  and check versions manually.

## 2. Latest-advisory web check

Web-search for advisories newer than the databases, for the stack actually
found in step 0: web framework and HTTP/multipart/auth libraries, language
runtime, JS framework + bundler, reverse proxy (nginx), Node, DB drivers,
image/crypto libraries. Compare against pinned versions. Deployed runtime
versions (nginx, Node, PHP) usually live on the server, not in the repo —
flag them for a server-side check rather than guessing.

## 3. Automated code scans

- Included in `scan.py` (sources `pattern` and `secret`): spoofable
  X-Forwarded-For/client-IP trust, JWT/OAuth credentials decoded without
  verification, SQL interpolation, XSS sinks, command injection, insecure
  deserialization, SSRF, open redirects, disabled TLS, weak hashing, wildcard
  CORS, debug mode, Dockerfile and nginx config issues; committed credentials
  (key formats, connection strings, hardcoded assignments, .env files).
  Standalone: `pattern_scan.py` / `secret_scan.py`, each with `--json`.

**3b. Deployed-posture probe** — for each *live* site in scope that the user
operates (never a third party): `python -I site_probe.py <https://site> --json`
— security headers (HSTS, CSP enforcement), cookie flags, CORS reflection,
exposed `.git`/`.env`, http→https redirect. This checks the deployed config
the repos can't show; pair it with the server-side version check from step 2.

Treat output as leads: verify reachability before a finding goes in the
report, and feed confirmed hot spots to the step-4 agents.

## 4. Code-level review agents

Spawn parallel read-only review agents, one per codebase (or per layer of a
large one). Every brief includes the universal checklist, plus the
stack-specific angles below, plus any regression items from the project notes.

**Universal checklist:**
- **AuthN**: session/JWT handling; tokens and OAuth/OIDC credentials must be
  signature-verified server-side before any claim is trusted (decoding is not
  verifying); token storage and lifetime.
- **AuthZ**: every endpoint returning or mutating user data checked for an
  ownership/permission test — member data is private by default; absence of a
  check is a finding even if "nobody would guess the URL".
- **Injection**: SQL values parameterized, identifiers allowlisted; command,
  header, and template injection.
- **Client identity**: anything keyed on client IP (rate limits, bans,
  allowlists) must use the trusted-proxy header via one audited helper, never
  raw X-Forwarded-For. Check rate-limit *coverage* too: auth, signup,
  password-reset and other abuse-prone routes.
- **XSS**: every HTML sink traced to its data source; one shared sanitizer
  path, not per-call-site discipline.
- **SSRF** / file handling: user-influenced URLs, paths, uploads, includes.
- **Secrets & config**: committed credentials, CORS, security headers/CSP,
  cookie flags, debug modes, verbose errors.

**Stack-specific angles:**
- *Python API (FastAPI/Flask/Django)*: dependency wiring of auth middlewares,
  wall/exempt route lists, pydantic validation gaps, `yaml.load`/pickle.
- *PHP site*: mysqli/PDO usage, `echo` of request data without
  `htmlspecialchars`, include/require paths, upload handling, session config,
  the bundled/vendored JS (innerHTML usage).
- *SPA (React/Vue)*: every `dangerouslySetInnerHTML`/`v-html` goes through one
  sanitizer component (DOMPurify allowlist); hrefs from API data go through a
  `safeUrl()`-style guard; token handling; server config headers (CSP —
  note if Report-Only).

Agents report file:line, severity, a concrete exploit scenario; verify
reachability before reporting; also list clean areas checked.

## 5. Report

Dated markdown report at `<reports-dir>/vuln-report-YYYY-MM-DD.md` (reports
dir per project notes; default `security-reports/` beside the targets):
executive summary, dependency CVEs, latest advisories vs pins, code findings
by severity, prioritized fix list. **Diff against the newest previous report
in that folder**: what's new, what's resolved, what's still open (its
remediation log is the baseline) — `scan.py --baseline` computes the
machine-findings part. Keep each run's scan JSON beside the report; it is the
next run's `--baseline`. Update `SECURITY-NOTES.md` with any new ground truth
and regression-check items.

Report only — fixes are a separate decision. When fixing: changes a consumer
depends on deploy in dependency order (e.g. client-side change before the API
starts enforcing); follow the project's deploy mechanics from the notes; never
run pipelines by hand unless the notes say otherwise. Smoke-test dependency
bumps before merging (install → import/boot the app with dummy secrets →
probe the critical auth routes).
