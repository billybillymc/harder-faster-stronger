#!/usr/bin/env python3
"""One-shot security scan orchestrator. Stdlib only (run with python -I).

Usage:
    python -I scan.py <target-root> [options]

Runs stack discovery plus all scanners (pattern_scan, secret_scan, and
osv_scan unless --no-network) in subprocesses and merges everything into one
unified JSON report on stdout — the single entrypoint an agent or CI job
needs. Human summary goes to stderr.

Options:
    --out FILE          also write the JSON report to FILE
    --baseline FILE     a previous run's JSON report; adds a diff section
                        (new / resolved / still-open, by fingerprint)
    --ignore-file FILE  suppression list (default: <target>/.scanignore.json);
                        format: {"ignore": [{"fingerprint": "...", "reason": "..."}]}
                        suppressed findings are kept under "suppressed", out of
                        the summary and the --fail-on gate
    --no-network        skip the OSV.dev dependency scan
    --fail-on LEVEL     exit 1 if any active finding is at LEVEL or above
    --discover-only     print only the stack-discovery JSON and exit
    --md-out FILE       also write a short markdown summary to FILE

Report schema (stable): {"schema": "hfs-scan/1", "generated", "target",
"stack", "summary", "findings", "suppressed", "diff", "errors"}. Every
finding has: source (pattern|secret|dependency), rule, severity
(CRITICAL|HIGH|MEDIUM|LOW), file, line, title, fingerprint.
"""
import json
import hashlib
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

HERE = Path(__file__).resolve().parent
SCHEMA = "hfs-scan/1"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", ".tox", "site-packages",
    "bower_components", "coverage", ".cache",
}

LANG_EXTS = {
    ".py": "python", ".php": "php", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".vue": "vue", ".rb": "ruby",
    ".go": "go", ".rs": "rust", ".java": "java", ".cs": "csharp",
    ".c": "c", ".cpp": "cpp", ".sql": "sql", ".sh": "shell",
}
MANIFEST_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "package.json",
    "composer.lock", "composer.json", "Gemfile.lock", "Gemfile",
    "go.mod", "Cargo.lock", "Cargo.toml", "Pipfile.lock", "poetry.lock",
    "pyproject.toml",
}
CI_NAMES = {".gitlab-ci.yml", ".travis.yml", "Jenkinsfile", "azure-pipelines.yml"}

# framework hint -> (which manifest kinds to look in, display name)
FRAMEWORK_HINTS = [
    ("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"),
    ("starlette", "Starlette"), ("tornado", "Tornado"), ("aiohttp", "aiohttp"),
    ("express", "Express"), ("react", "React"), ("vue", "Vue"),
    ("next", "Next.js"), ("nuxt", "Nuxt"), ("svelte", "Svelte"),
    ("laravel/framework", "Laravel"), ("symfony/", "Symfony"),
    ("rails", "Rails"), ("gin-gonic", "Gin"),
]


def walk(root):
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir():
                if e.name not in SKIP_DIRS:
                    stack.append(e)
            elif e.is_file():
                yield e


def discover(root):
    langs, manifests, dockerfiles, web_configs, ci = {}, [], [], [], []
    base_images, frameworks = set(), set()
    for path in walk(root):
        rel = str(path.relative_to(root))
        name = path.name
        lang = LANG_EXTS.get(path.suffix.lower())
        if lang:
            langs[lang] = langs.get(lang, 0) + 1
        if name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
            manifests.append(rel)
            try:
                text = path.read_text(encoding="utf-8", errors="replace")[:100_000].lower()
                for hint, display in FRAMEWORK_HINTS:
                    if hint in text:
                        frameworks.add(display)
            except OSError:
                pass
        if name.lower().startswith("dockerfile") or name.lower().endswith(".dockerfile"):
            dockerfiles.append(rel)
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"\s*FROM\s+(\S+)", line, re.IGNORECASE)
                    if m and not m.group(1).startswith("$"):
                        base_images.add(m.group(1))
            except OSError:
                pass
        if name.endswith(".conf") or name == ".htaccess":
            web_configs.append(rel)
        if name in CI_NAMES or ".github\\workflows" in rel or ".github/workflows" in rel:
            ci.append(rel)
    return {
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "frameworks": sorted(frameworks),
        "manifests": sorted(manifests),
        "dockerfiles": sorted(dockerfiles),
        "base_images": sorted(base_images),
        "web_configs": sorted(web_configs),
        "ci": sorted(ci),
    }


def run_tool(script, args, timeout=900):
    cmd = [sys.executable, "-I", str(HERE / script)] + args
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
    )


def fp(text):
    return hashlib.sha1(text.encode()).hexdigest()[:12]


DB_SEV_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
              "MEDIUM": "MEDIUM", "LOW": "LOW"}


def collect(target, no_network, errors):
    findings = []

    p = run_tool("pattern_scan.py", [str(target), "--json"])
    if p.returncode == 0 and p.stdout.strip():
        for f in json.loads(p.stdout):
            f["source"] = "pattern"
            findings.append(f)
    else:
        errors.append(f"pattern_scan failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")

    p = run_tool("secret_scan.py", [str(target), "--json"])
    if p.returncode == 0 and p.stdout.strip():
        for f in json.loads(p.stdout):
            f["source"] = "secret"
            f["title"] = f.get("note") or f["rule"]
            findings.append(f)
    else:
        errors.append(f"secret_scan failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")

    if not no_network:
        try:
            p = run_tool("osv_scan.py", [str(target)])
            if p.returncode == 0 and p.stdout.strip():
                report = json.loads(p.stdout)
                for manifest, pkgs in report.items():
                    for pkg, advisories in pkgs.items():
                        for adv in advisories:
                            sev = DB_SEV_MAP.get(
                                (adv.get("db_severity") or "").upper(), "MEDIUM")
                            findings.append({
                                "source": "dependency",
                                "rule": adv["id"],
                                "severity": sev,
                                "file": manifest,
                                "line": 0,
                                "title": f"{pkg}: {adv.get('summary', '')}".strip(),
                                "aliases": adv.get("aliases", []),
                                "fixed_versions": adv.get("fixed_versions", []),
                                "cvss": adv.get("severity", []),
                                "fingerprint": fp(f"dep|{manifest}|{pkg}|{adv['id']}"),
                            })
            else:
                errors.append(f"osv_scan failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
        except subprocess.TimeoutExpired:
            errors.append("osv_scan timed out")

    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["file"], f.get("line", 0)))
    return findings


def main():
    argv = sys.argv[1:]

    def opt(flag):
        return argv[argv.index(flag) + 1] if flag in argv else None

    out_file, baseline_file = opt("--out"), opt("--baseline")
    ignore_file, md_out = opt("--ignore-file"), opt("--md-out")
    fail_on = (opt("--fail-on") or "").upper() or None
    no_network = "--no-network" in argv
    discover_only = "--discover-only" in argv
    opt_values = {v for v in (out_file, baseline_file, ignore_file, md_out, opt("--fail-on")) if v}
    paths = [a for a in argv if not a.startswith("--") and a not in opt_values]
    if not paths:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    target = Path(paths[0]).resolve()
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        sys.exit(2)

    stack = discover(target)
    if discover_only:
        print(json.dumps(stack, indent=2))
        return

    errors = []
    findings = collect(target, no_network, errors)

    # Suppressions
    ignore_path = Path(ignore_file) if ignore_file else target / ".scanignore.json"
    ignored = {}
    if ignore_path.is_file():
        try:
            data = json.loads(ignore_path.read_text(encoding="utf-8"))
            ignored = {e["fingerprint"]: e.get("reason", "") for e in data.get("ignore", [])}
        except (OSError, ValueError, KeyError) as e:
            errors.append(f"could not read ignore file {ignore_path}: {e}")
    active, suppressed = [], []
    for f in findings:
        if f["fingerprint"] in ignored:
            f["suppress_reason"] = ignored[f["fingerprint"]]
            suppressed.append(f)
        else:
            active.append(f)

    # Baseline diff
    diff = None
    if baseline_file:
        try:
            prev = json.loads(Path(baseline_file).read_text(encoding="utf-8"))
            prev_fps = {f["fingerprint"] for f in prev.get("findings", [])}
            cur_fps = {f["fingerprint"] for f in findings}
            diff = {
                "baseline": baseline_file,
                "new": [f for f in active if f["fingerprint"] not in prev_fps],
                "resolved": sorted(prev_fps - cur_fps),
                "still_open": len(cur_fps & prev_fps),
            }
        except (OSError, ValueError) as e:
            errors.append(f"could not read baseline {baseline_file}: {e}")

    counts = {}
    for f in active:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    report = {
        "schema": SCHEMA,
        "generated": date.today().isoformat(),
        "target": str(target),
        "stack": stack,
        "summary": {
            "total": len(active),
            "by_severity": counts,
            "by_source": {
                src: sum(1 for f in active if f["source"] == src)
                for src in ("pattern", "secret", "dependency")
            },
            "suppressed": len(suppressed),
        },
        "findings": active,
        "suppressed": suppressed,
        "diff": diff,
        "errors": errors,
    }

    out = json.dumps(report, indent=2)
    print(out)
    if out_file:
        Path(out_file).write_text(out, encoding="utf-8")
    if md_out:
        Path(md_out).write_text(markdown_summary(report), encoding="utf-8")

    sev_line = ", ".join(f"{counts.get(s, 0)} {s.lower()}" for s in SEV_ORDER if counts.get(s))
    print(f"# {len(active)} active finding(s): {sev_line or 'none'}; "
          f"{len(suppressed)} suppressed", file=sys.stderr)
    if diff:
        print(f"# vs baseline: {len(diff['new'])} new, {len(diff['resolved'])} resolved, "
              f"{diff['still_open']} still open", file=sys.stderr)
    for e in errors:
        print(f"# ERROR: {e}", file=sys.stderr)

    if fail_on and any(
        SEV_ORDER.get(f["severity"], 9) <= SEV_ORDER.get(fail_on, 0) for f in active
    ):
        sys.exit(1)


def markdown_summary(report):
    lines = [f"# Security scan — {report['target']}",
             f"*Generated {report['generated']} (schema {report['schema']})*", ""]
    s = report["summary"]
    sev = ", ".join(f"{v} {k.lower()}" for k, v in sorted(
        s["by_severity"].items(), key=lambda kv: SEV_ORDER.get(kv[0], 9)))
    lines.append(f"**{s['total']} active findings** ({sev or 'none'}); "
                 f"{s['suppressed']} suppressed.")
    st = report["stack"]
    lines += ["", "## Stack",
              f"- Languages: {', '.join(st['languages']) or '-'}",
              f"- Frameworks: {', '.join(st['frameworks']) or '-'}",
              f"- Manifests: {', '.join(st['manifests']) or '-'}",
              f"- Base images: {', '.join(st['base_images']) or '-'}", ""]
    if report.get("diff"):
        d = report["diff"]
        lines += [f"## Diff vs baseline — {len(d['new'])} new, "
                  f"{len(d['resolved'])} resolved, {d['still_open']} still open", ""]
    lines.append("## Findings")
    for f in report["findings"]:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
        lines.append(f"- **[{f['severity']}] {f['rule']}** `{loc}` — {f.get('title', '')} "
                     f"(`{f['fingerprint']}`)")
    for e in report.get("errors", []):
        lines.append(f"- ⚠ {e}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
