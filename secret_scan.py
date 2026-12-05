#!/usr/bin/env python3
"""Committed-secrets scan. Stdlib only (run with python -I).

Usage:
    python -I secret_scan.py <repo-root> [--json] [--all]

By default scans only git-tracked files when the target is a git repo (that's
what "committed" means); --all walks the whole tree instead. Flags known
credential formats (AWS, Google, Slack, GitHub, Stripe, private key blocks,
JWT literals) plus generic hardcoded password/secret assignments, with
placeholder filtering and an entropy floor to cut noise. Values are redacted
in output. Heuristics only — verify before reporting onward, and remember a
secret that was ever committed needs rotation, not just deletion.
"""
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):  # never crash on console codepages
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", ".tox", "site-packages", "coverage",
}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
              "Cargo.lock", "poetry.lock", "Pipfile.lock", "go.sum"}
MAX_FILE = 2 * 1024 * 1024

PATTERNS = [
    ("PRIVATE-KEY", "CRITICAL", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
    ("AWS-KEY", "CRITICAL", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE-API-KEY", "HIGH", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("SLACK-TOKEN", "CRITICAL", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("GITHUB-TOKEN", "CRITICAL", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GITLAB-TOKEN", "CRITICAL", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b")),
    ("STRIPE-LIVE", "CRITICAL", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b")),
    ("SENDGRID", "HIGH", re.compile(r"\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b")),
    ("TWILIO", "HIGH", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("JWT-LITERAL", "MEDIUM", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.")),
    ("CONN-STRING", "HIGH", re.compile(r"\b(mysql|postgres(ql)?|mongodb(\+srv)?|redis|amqp)://[^\s'\"@]{1,64}:[^\s'\"@]{3,}@", re.I)),
]

GENERIC = re.compile(
    r"""(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key|client[_-]?secret)\b
        ["']?\s*(?:[:=]|=>)\s*["']([^"'\s]{8,})["']""",
    re.VERBOSE,
)
PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|change_this|placeholder|your[_-]?|xxx+|dummy|sample|"
    r"fixme|todo|<[^>]*>|\{\{|\$\{|%s|os\.environ|getenv|env\(|process\.env|secrets?\.|"
    r"\*{3,}|^\.{3,}$|^-+$)"
)


def entropy(s):
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def git_files(root):
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=60,
        )
        if out.returncode != 0:
            return None
        return [root / f for f in out.stdout.decode("utf-8", "replace").split("\0") if f]
    except (OSError, subprocess.TimeoutExpired):
        return None


def walk_files(root):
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


def redact(value):
    return value[:4] + f"...({len(value)} chars)"


def scan_file(path, rel):
    findings = []
    try:
        if path.stat().st_size > MAX_FILE:
            return findings
        raw = path.read_bytes()
    except OSError:
        return findings
    if b"\0" in raw[:8000]:
        return findings
    text = raw.decode("utf-8", errors="replace")

    name = path.name.lower()
    if name.startswith(".env") and not any(w in name for w in ("example", "sample", "template", "dist")):
        findings.append({
            "rule": "ENV-FILE", "severity": "HIGH", "file": rel, "line": 1,
            "match": "", "note": "environment file committed - likely holds live secrets",
        })

    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        for rule, sev, rx in PATTERNS:
            m = rx.search(line)
            if m:
                findings.append({
                    "rule": rule, "severity": sev, "file": rel, "line": lineno,
                    "match": redact(m.group(0)), "note": "",
                })
        m = GENERIC.search(line)
        if m:
            value = m.group(2)
            if PLACEHOLDER.search(value) or PLACEHOLDER.search(line):
                continue
            if len(set(value)) <= 3:
                continue
            sev = "HIGH" if entropy(value) >= 3.0 else "LOW"
            findings.append({
                "rule": "HARDCODED-" + m.group(1).upper().replace("-", "_"),
                "severity": sev, "file": rel, "line": lineno,
                "match": redact(value), "note": "hardcoded credential assignment",
            })
    return findings


def main():
    argv = sys.argv[1:]
    as_json = "--json" in argv
    walk_all = "--all" in argv
    fail_on = None
    if "--fail-on" in argv:
        fail_on = argv[argv.index("--fail-on") + 1].upper()
    paths = [a for a in argv if not a.startswith("--") and a != fail_on]
    if not paths:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    root = Path(paths[0]).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        sys.exit(2)

    files = None
    if not walk_all and (root / ".git").exists():
        files = git_files(root)
    if files is None:
        files = list(walk_files(root))

    findings = []
    seen_dirs_note = 0
    for path in files:
        if path.name in SKIP_NAMES or not path.is_file():
            continue
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        findings.extend(scan_file(path, rel))
        seen_dirs_note += 1

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"]))
    seen = {}
    for f in findings:
        base = f"{f['rule']}|{f['file']}|{f['match']}"
        seen[base] = seen.get(base, 0) + 1
        if seen[base] > 1:
            base += f"|{seen[base]}"
        f["fingerprint"] = hashlib.sha1(base.encode()).hexdigest()[:12]

    if as_json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            note = f" - {f['note']}" if f["note"] else ""
            print(f"[{f['severity']}] {f['rule']} {f['file']}:{f['line']} {f['match']}{note}")
        print(f"\n# {seen_dirs_note} files scanned, {len(findings)} finding(s)", file=sys.stderr)
        print("# A secret ever committed needs rotation, not just removal.", file=sys.stderr)

    if fail_on and any(
        order[f["severity"]] <= order.get(fail_on, 0) for f in findings
    ):
        sys.exit(1)


if __name__ == "__main__":
    main()
