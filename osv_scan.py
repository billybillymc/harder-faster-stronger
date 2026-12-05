#!/usr/bin/env python3
"""Multi-ecosystem dependency CVE scan via OSV.dev. Stdlib only (run with python -I).

Usage:
    python -I osv_scan.py <repo-root-or-manifest> [--json-out FILE]

Point it at a repo root and it discovers every supported manifest/lockfile
(pruning node_modules, vendor, venv, ...), or point it at a single manifest.
Stdout: JSON report {manifest: {"pkg==ver": [advisories]}} with id, CVE
aliases, summary, CVSS, fixed versions. Stderr: per-manifest totals.

Supported manifests -> OSV ecosystem:
    requirements*.txt, Pipfile.lock, poetry.lock  -> PyPI
    package-lock.json, yarn.lock (v1)             -> npm
    composer.lock                                 -> Packagist
    Gemfile.lock                                  -> RubyGems
    go.mod                                        -> Go
    Cargo.lock                                    -> crates.io
"""
import json
import re
import sys
import urllib.request
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):  # never crash on console codepages
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
BATCH_CHUNK = 500

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", ".tox", "site-packages", "bower_components",
}


def read_text(path):
    return path.read_text(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------- parsers
# Each parser returns [(name, version)].

def parse_requirements(path):
    pkgs = []
    for line in read_text(path).splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9._\-]+)(?:\[[^\]]*\])?==([A-Za-z0-9.!+\-]+)", line)
        if m:
            pkgs.append((m.group(1), m.group(2)))
    return pkgs


def parse_pipfile_lock(path):
    data = json.loads(read_text(path))
    pkgs = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = (info or {}).get("version", "")
            if ver.startswith("=="):
                pkgs.append((name, ver[2:]))
    return pkgs


def parse_toml_lock(path):
    """poetry.lock / Cargo.lock: [[package]] blocks with name/version lines."""
    pkgs = []
    name = ver = None
    in_pkg = False
    for line in read_text(path).splitlines():
        line = line.strip()
        if line.startswith("[["):
            if in_pkg and name and ver:
                pkgs.append((name, ver))
            in_pkg = line == "[[package]]"
            name = ver = None
            continue
        if in_pkg:
            m = re.match(r'name\s*=\s*"([^"]+)"', line)
            if m:
                name = m.group(1)
            m = re.match(r'version\s*=\s*"([^"]+)"', line)
            if m:
                ver = m.group(1)
    if in_pkg and name and ver:
        pkgs.append((name, ver))
    return pkgs


def parse_package_lock(path):
    data = json.loads(read_text(path))
    pkgs = set()
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfile v2/v3
        for key, info in packages.items():
            if not key or not isinstance(info, dict):
                continue
            ver = info.get("version")
            name = info.get("name")
            if not name and "node_modules/" in key:
                name = key.rsplit("node_modules/", 1)[1]
            if name and ver:
                pkgs.add((name, ver))
    def walk_v1(deps):  # lockfile v1
        for name, info in (deps or {}).items():
            if isinstance(info, dict):
                if info.get("version"):
                    pkgs.add((name, info["version"]))
                walk_v1(info.get("dependencies"))
    walk_v1(data.get("dependencies"))
    return sorted(pkgs)


def parse_yarn_lock(path):
    """yarn.lock v1: '"name@range", name@range:' header then '  version "x"'."""
    pkgs = set()
    pending = []
    for line in read_text(path).splitlines():
        if line and not line.startswith((" ", "\t", "#")) and line.rstrip().endswith(":"):
            pending = []
            for entry in line.rstrip().rstrip(":").split(","):
                entry = entry.strip().strip('"')
                if "@" in entry:
                    name = entry.rsplit("@", 1)[0]
                    if name:
                        pending.append(name)
        else:
            m = re.match(r'\s+version\s+"([^"]+)"', line)
            if m:
                for name in pending:
                    pkgs.add((name, m.group(1)))
                pending = []
    return sorted(pkgs)


def parse_composer_lock(path):
    data = json.loads(read_text(path))
    pkgs = []
    for section in ("packages", "packages-dev"):
        for p in data.get(section) or []:
            name, ver = p.get("name"), (p.get("version") or "").lstrip("v")
            if name and ver and not ver.startswith("dev-"):
                pkgs.append((name, ver))
    return pkgs


def parse_gemfile_lock(path):
    pkgs = []
    in_specs = False
    for line in read_text(path).splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            if line and not line.startswith(" "):
                in_specs = False
                continue
            m = re.match(r"^    ([A-Za-z0-9._\-]+) \((\d[^),]*)\)\s*$", line)
            if m:
                pkgs.append((m.group(1), m.group(2)))
    return pkgs


def parse_go_mod(path):
    pkgs = []
    in_require = False
    for line in read_text(path).splitlines():
        line = line.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        m = None
        if in_require:
            m = re.match(r"^([^\s]+)\s+v(\S+)$", line)
        elif line.startswith("require "):
            m = re.match(r"^require\s+([^\s]+)\s+v(\S+)$", line)
        if m:
            pkgs.append((m.group(1), m.group(2)))
    return pkgs


MANIFESTS = [
    # (filename matcher, ecosystem, parser)
    (lambda n: n.startswith("requirements") and n.endswith(".txt"), "PyPI", parse_requirements),
    (lambda n: n == "Pipfile.lock", "PyPI", parse_pipfile_lock),
    (lambda n: n == "poetry.lock", "PyPI", parse_toml_lock),
    (lambda n: n == "package-lock.json", "npm", parse_package_lock),
    (lambda n: n == "yarn.lock", "npm", parse_yarn_lock),
    (lambda n: n == "composer.lock", "Packagist", parse_composer_lock),
    (lambda n: n == "Gemfile.lock", "RubyGems", parse_gemfile_lock),
    (lambda n: n == "go.mod", "Go", parse_go_mod),
    (lambda n: n == "Cargo.lock", "crates.io", parse_toml_lock),
]

UNSUPPORTED = {"pnpm-lock.yaml", "Pipfile", "composer.json"}  # noted, not parsed


def match_manifest(name):
    for matcher, eco, parser in MANIFESTS:
        if matcher(name):
            return eco, parser
    return None


def discover(root):
    """Yield (path, ecosystem, parser) for every supported manifest under root."""
    found = []
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        names = {e.name for e in entries}
        for e in entries:
            if e.is_dir():
                if e.name not in SKIP_DIRS:
                    stack.append(e)
                continue
            if e.name in UNSUPPORTED:
                print(f"# note: {e} found but not parsed (unsupported format)", file=sys.stderr)
                continue
            m = match_manifest(e.name)
            if not m:
                continue
            # Prefer lockfiles over loose manifests in the same directory.
            if e.name == "yarn.lock" and "package-lock.json" in names:
                continue
            if e.name.startswith("requirements") and ("poetry.lock" in names or "Pipfile.lock" in names):
                continue
            found.append((e, m[0], m[1]))
    return found


def post_json(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    return json.load(urllib.request.urlopen(req, timeout=60))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    json_out = None
    if "--json-out" in sys.argv:
        json_out = sys.argv[sys.argv.index("--json-out") + 1]
    if not args:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    target = Path(args[0])

    manifests = []
    if target.is_file():
        m = match_manifest(target.name)
        if not m:
            print(f"error: unrecognized manifest {target.name}", file=sys.stderr)
            sys.exit(2)
        manifests = [(target, m[0], m[1])]
    elif target.is_dir():
        manifests = discover(target)
    else:
        print(f"error: {target} not found", file=sys.stderr)
        sys.exit(2)

    if not manifests:
        print("# no supported manifests found", file=sys.stderr)
        print("{}")
        return

    # Collect all queries: (manifest_label, ecosystem, name, version)
    entries = []
    for path, eco, parser in manifests:
        try:
            label = str(path.relative_to(target)) if target.is_dir() else str(path)
        except ValueError:
            label = str(path)
        try:
            pkgs = parser(path)
        except Exception as e:
            print(f"# error parsing {label}: {e}", file=sys.stderr)
            continue
        for name, ver in pkgs:
            entries.append((label, eco, name, ver))

    results = []
    for i in range(0, len(entries), BATCH_CHUNK):
        chunk = entries[i:i + BATCH_CHUNK]
        queries = [
            {"package": {"name": n, "ecosystem": eco}, "version": v}
            for _, eco, n, v in chunk
        ]
        res = post_json(OSV_BATCH, {"queries": queries})
        results.extend(res["results"])

    detail_cache = {}
    report = {}
    vuln_pkgs = 0
    for (label, eco, name, ver), result in zip(entries, results):
        vulns = result.get("vulns") or []
        if not vulns:
            continue
        vuln_pkgs += 1
        advisories = []
        for vu in vulns:
            vid = vu["id"]
            if vid not in detail_cache:
                try:
                    detail_cache[vid] = post_json_get(OSV_VULN + vid)
                except Exception as e:
                    detail_cache[vid] = {"id": vid, "error": str(e)}
            d = detail_cache[vid]
            fixed = []
            for aff in d.get("affected", []):
                if aff.get("package", {}).get("name", "").lower() != name.lower():
                    continue
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            fixed.append(ev["fixed"])
            advisories.append({
                "id": d.get("id", vid),
                "aliases": d.get("aliases", []),
                "summary": d.get("summary") or (d.get("details") or "")[:200],
                "severity": [s.get("score") for s in d.get("severity", [])],
                "db_severity": (d.get("database_specific") or {}).get("severity"),
                "fixed_versions": sorted(set(fixed)),
            })
        report.setdefault(label, {})[f"{name}=={ver}"] = advisories

    out = json.dumps(report, indent=2)
    print(out)
    if json_out:
        Path(json_out).write_text(out, encoding="utf-8")
    print(
        f"\n# {len(manifests)} manifest(s), {len(entries)} packages scanned, "
        f"{vuln_pkgs} with known vulns",
        file=sys.stderr,
    )
    for path, eco, _ in manifests:
        print(f"#   {path} [{eco}]", file=sys.stderr)


def post_json_get(url):
    return json.load(urllib.request.urlopen(url, timeout=60))


if __name__ == "__main__":
    main()
