#!/usr/bin/env python3
"""Rewrite raw X-Forwarded-For parsing into a trusted client-IP helper. Stdlib only.

Usage:
    python -I xff_sweep.py <repo-root> [--helper NAME] [--import LINE] [--dry-run]

Rewrites every
    <var>.headers.get("x-forwarded-for", "").split(",")[0].strip()
into
    <helper>(<var>)
and inserts the helper's import after the last complete top-level import
(paren-aware: never lands inside a multi-line import). Files that define the
helper themselves are skipped.

Defaults match the original Bingeclock sweep (helper client_ip, import
"from services.security import client_ip"); override both for other codebases.
Pair with pattern_scan.py's XFF-PY rule to find remaining/other-shaped sites.
"""
import re
import sys
from pathlib import Path


def get_opt(argv, flag, default):
    if flag in argv:
        return argv[argv.index(flag) + 1]
    return default


def main():
    argv = sys.argv[1:]
    paths = [a for a in argv if not a.startswith("--")]
    helper = get_opt(argv, "--helper", "client_ip")
    import_line = get_opt(argv, "--import", f"from services.security import {helper}")
    dry_run = "--dry-run" in argv
    # drop option values from positional paths
    for flag in ("--helper", "--import"):
        if flag in argv:
            val = argv[argv.index(flag) + 1]
            if val in paths:
                paths.remove(val)
    if not paths:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    root = Path(paths[0])

    pattern = re.compile(
        r'(\w+)\.headers\.get\(\s*["\']x-forwarded-for["\']\s*,\s*["\']{2}\s*\)'
        r'\.split\(\s*["\'],["\']\s*\)\[0\]\.strip\(\)',
        re.IGNORECASE,
    )
    skip_dirs = ("__pycache__", "venv", ".venv", "node_modules", ".git", "site-packages")
    changed = []
    for py in root.rglob("*.py"):
        rel = py.relative_to(root).as_posix()
        if any(part in skip_dirs for part in py.parts):
            continue
        text = py.read_text(encoding="utf-8")
        if f"def {helper}(" in text:  # don't rewrite the helper's own definition file
            continue
        new_text, n = pattern.subn(lambda m: f"{helper}({m.group(1)})", text)
        if not n:
            continue
        if import_line not in new_text:
            lines = new_text.splitlines(keepends=True)
            # Find the line index just past the last COMPLETE top-level import
            # statement near the top (multi-line parenthesized imports included).
            insert_at = 0
            i = 0
            limit = min(len(lines), 120)
            while i < limit:
                line = lines[i]
                if re.match(r"^(from |import )", line):
                    depth = line.count("(") - line.count(")")
                    while depth > 0 and i + 1 < len(lines):
                        i += 1
                        depth += lines[i].count("(") - lines[i].count(")")
                    insert_at = i + 1
                i += 1
            lines.insert(insert_at, import_line.rstrip("\n") + "\n")
            new_text = "".join(lines)
        if not dry_run:
            py.write_text(new_text, encoding="utf-8")
        changed.append((rel, n))

    for rel, n in sorted(changed):
        print(f"{rel}: {n}")
    verb = "would change" if dry_run else "changed"
    print(f"\n{verb} {len(changed)} files, {sum(n for _, n in changed)} replacements")


if __name__ == "__main__":
    main()
