# harder-faster-stronger — reusable security-review toolkit

A general vulnerability-review loop you can point at any codebase: dependency
CVEs across ecosystems, heuristic code-pattern and secret scans, parallel
code-review agents, and a dated report diffed against the previous run.

All scripts are **stdlib-only Python** — no pip install; run them with
`python -I`. They are advisory scanners: output is leads to verify, not
verdicts.

Grown out of the Bingeclock reviews; the rules encode the classes of bugs
those actually found (spoofable X-Forwarded-For rate-limit keying, OAuth
credentials decoded without signature verification, missing authorization on
member data, SQL interpolation, unsanitized HTML sinks, committed secrets),
generalized so the same loop finds them anywhere.

## The loop

Task definition: [`vuln-review-SKILL.md`](vuln-review-SKILL.md) — copy it to a
project's `.claude/skills/vuln-review/SKILL.md` (the live Bingeclock copy is
`C:\bingeclock_whole\.claude\skills\vuln-review\SKILL.md`). It is
target-agnostic; everything project-specific lives in a per-project
`SECURITY-NOTES.md` the skill reads first — see
[`examples/bingeclock-SECURITY-NOTES.md`](examples/bingeclock-SECURITY-NOTES.md)
for a filled-in one that doubles as the template (canonical branches, deploy
mechanics, regression-check items, reports dir).

Steps: project notes → stack discovery → **(1)** dependency CVE scan →
**(2)** latest-advisory web check → **(3)** pattern + secret scans →
**(4)** deployed-posture probe → **(5)** parallel read-only review agents
(universal + stack-specific briefs) → **(6)** dated report diffed against the
previous one. Steps 1–4 are one `scan.py` call plus one `site_probe.py` call.

## For agents / CI (start here)

```
python -I scan.py <repo-root> --out scan.json [--baseline prev-scan.json] [--fail-on HIGH]
python -I selftest.py                # after any change to the toolkit itself
```

`scan.py` is the single entrypoint: it runs stack discovery plus all
scanners and emits one unified JSON report (schema `hfs-scan/1`) on stdout —
`{schema, generated, target, stack, summary, findings, suppressed, diff,
errors}`; every finding has `source` (pattern|secret|dependency), `rule`,
`severity` (CRITICAL|HIGH|MEDIUM|LOW), `file`, `line`, `title` and a stable
`fingerprint` (line-number-independent, so unrelated edits don't churn it).

- **Diffing runs**: pass the previous report via `--baseline` → the report
  gains `diff.new` / `diff.resolved` / `diff.still_open` by fingerprint.
- **Accepted risks**: put fingerprints in `<target>/.scanignore.json`
  (`{"ignore": [{"fingerprint": "...", "reason": "..."}]}`) — they move to
  `suppressed`, out of the summary and the `--fail-on` gate.
- **Gating**: `--fail-on HIGH` exits 1 if any active finding is HIGH+.
- **Offline**: `--no-network` skips the OSV query; `--discover-only` prints
  just the stack JSON; `--md-out FILE` writes a markdown summary.
- All output is advisory: verify reachability before acting on a finding.

## Tools

### scan.py — one-shot orchestrator
```
python -I scan.py <repo-root> [--out F] [--baseline F] [--ignore-file F]
                  [--no-network] [--fail-on LEVEL] [--discover-only] [--md-out F]
```
Stack discovery (languages, frameworks, manifests, Dockerfile base images,
web configs, CI) + pattern_scan + secret_scan + osv_scan in subprocesses,
merged into the unified JSON above. Scanner failures land in `errors` instead
of killing the run.

### osv_scan.py — multi-ecosystem dependency CVE scan
```
python -I osv_scan.py <repo-root-or-manifest> [--json-out FILE]
```
Auto-discovers manifests under the root — `requirements*.txt`, `poetry.lock`,
`Pipfile.lock` (PyPI), `package-lock.json`, `yarn.lock` (npm),
`composer.lock` (Packagist), `Gemfile.lock` (RubyGems), `go.mod` (Go),
`Cargo.lock` (crates.io) — pruning node_modules/vendor/venv, then
batch-queries OSV.dev and pulls each advisory's details. Stdout: JSON mapping
manifest → `package==version` → advisories (id, CVE aliases, summary, CVSS,
fixed versions). Stderr: totals. Prefers lockfiles when both exist in a
directory. Scan the *canonical* manifest (see project notes), not a stale
local checkout.

### pattern_scan.py — heuristic code-level security scan
```
python -I pattern_scan.py <repo-root> [--json] [--min-severity HIGH]
                          [--fail-on HIGH] [--rules]
```
~45 rules over Python, PHP, JS/TS, Dockerfiles and nginx confs: spoofable
client-IP headers, JWT/OAuth decoded-not-verified, SQL interpolation, XSS
sinks (echo of request data, innerHTML, dangerouslySetInnerHTML without a
sanitizer), command injection, insecure deserialization
(pickle/yaml.load/unserialize), LFI/SSRF, open redirects, disabled TLS
verification, weak credential hashing, wildcard CORS, debug mode, eval,
curl-pipe-sh and baked-in secrets in Dockerfiles, legacy TLS/autoindex in
nginx. Reports `[SEVERITY] RULE file:line`, the offending line, remediation
advice and a stable fingerprint; `--rules` lists the rule set. Skips
vendored/minified code; tags findings in test paths.

### secret_scan.py — committed-secrets scan
```
python -I secret_scan.py <repo-root> [--json] [--all]
```
Scans git-tracked files (or the whole tree with `--all`) for credential
formats (AWS/Google/Slack/GitHub/GitLab/Stripe/SendGrid/Twilio keys, private
key blocks, JWT literals, connection strings with passwords), hardcoded
password/secret assignments (placeholder-filtered, entropy-scored), and
committed `.env` files. Values are redacted in output. A secret ever
committed needs rotation, not just removal.

### xff_sweep.py — client-IP refactor sweep
```
python -I xff_sweep.py <repo-root> [--helper NAME] [--import LINE] [--dry-run]
```
Rewrites every `X.headers.get("x-forwarded-for", "").split(",")[0].strip()`
into `<helper>(X)` and inserts the helper's import (paren-aware; skips the
file defining the helper). Defaults match the 2026-12-05 Bingeclock sweep
(56 sites, 33 files); override `--helper`/`--import` for other codebases.
Detection of remaining/other-shaped sites: pattern_scan.py's XFF rules.

### site_probe.py — deployed-posture probe (read-only)
```
python -I site_probe.py <https://your-site> [--json]
```
**Only against sites you operate or are authorized to test.** About ten GET
requests, no fuzzing: security headers (HSTS, CSP — flags Report-Only,
nosniff, clickjacking, Referrer-/Permissions-Policy), cookie flags, CORS
origin-reflection (with/without credentials), version disclosure, exposed
`/.git/HEAD`, `/.git/config`, `/.env`, `/server-status`, and the
http→https redirect. Covers what the repo can't show — the live config.

### selftest.py — toolkit regression test
```
python -I selftest.py [--network]
```
Builds a fixture codebase seeded with every bug class the scanners must
catch and asserts each tool finds it (plus fingerprints, baseline diffing,
suppression, fail-on gating, placeholder filtering). Run after any change to
the toolkit; `--network` adds a live OSV check against a known-vulnerable pin.

## Not scripts, but part of the loop
- **Native auditors** where available: `npm audit --json`, `composer audit`,
  `pip-audit`, `cargo audit` — they see resolution context OSV queries don't.
- **Review agents**: parallel read-only subagents per codebase; universal and
  stack-specific briefs live in the SKILL.md.
- **Web advisory check**: searches for stack advisories newer than the
  databases, for whatever stack discovery actually found.
- **Deploy/fix discipline**: per-project (notes file) — dependency-order
  deploys, no hand-run pipelines, smoke-test dependency bumps before merging.
