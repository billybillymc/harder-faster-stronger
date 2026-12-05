#!/usr/bin/env python3
"""Toolkit self-test. Stdlib only.

Usage:
    python -I selftest.py [--network]

Builds a fixture codebase seeded with every bug class the scanners must
catch, runs each tool against it in a subprocess, and asserts the expected
findings fire. Run after any change to the toolkit. --network also exercises
osv_scan against OSV.dev with a known-vulnerable pin.

Exit 0 = all checks pass; exit 1 lists the failures.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

FIXTURE = {
    "src/app.py": '''import base64, json, pickle, yaml, requests, jwt

def handler(request):
    ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    claims = json.loads(base64.urlsafe_b64decode(credential.split(".")[1] + "=="))
    requests.get(url, verify=False)
    data = pickle.loads(blob)
    cfg = yaml.load(body)
    return ip, claims, data, cfg
''',
    "web/page.php": '''<?php
echo $_GET["name"];
include($_GET["page"] . ".php");
mysqli_query($conn, "SELECT * FROM t WHERE id=" . $_POST["id"]);
exec("convert " . $file);
$ip = $_SERVER['HTTP_X_FORWARDED_FOR'];
''',
    "web/ui.js": '''el.innerHTML = userValue;
const claims = jwt.decode(token);
https.request({rejectUnauthorized: false});
db.query(`SELECT * FROM t WHERE id = ${id}`);
''',
    "src/config.py": '''AWS_KEY = "AKIAIOSFODNN7REALKEY"
password = "s3cr3tPassw0rd!x9"
db_url = "mysql://root:hunter2pass@db.internal/app"
example_secret = "changeme-placeholder"
''',
    ".env": "JWT_SECRET_KEY=abc123def456\n",
    "Dockerfile": '''FROM python:latest
ENV API_KEY=supersecretvalue123
ADD https://example.com/tool.tar.gz /opt/
RUN curl -sSL https://get.example.com/install.sh | sh
''',
    "nginx.conf": '''server {
    autoindex on;
    server_tokens on;
    ssl_protocols TLSv1 TLSv1.2;
}
''',
    "requirements.txt": "requests==2.19.1\n",
}

EXPECT_PATTERN = {
    "XFF-PY", "SQLI-PY-FSTR", "JWT-MANUAL", "TLS-PY", "DESER-PY-PICKLE",
    "DESER-PY-YAML", "SSRF-PY",
    "XSS-PHP-ECHO", "LFI-PHP", "SQLI-PHP-REQ", "CMD-PHP", "XFF-PHP",
    "XSS-JS-INNERHTML", "JWT-JS-DECODE", "TLS-JS", "SQLI-JS-TPL",
    "DOCKER-CURL-SH", "DOCKER-SECRET-ENV", "DOCKER-UNPINNED", "DOCKER-ADD-URL",
    "NGINX-AUTOINDEX", "NGINX-WEAK-TLS", "NGINX-TOKENS",
}
EXPECT_SECRET = {"AWS-KEY", "HARDCODED-PASSWORD", "CONN-STRING", "ENV-FILE"}
# must NOT fire: the placeholder line in config.py
FORBID_SECRET_LINES = {("src/config.py", 4), ("src\\config.py", 4)}

failures = []


def check(name, cond, detail=""):
    status = "ok" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" - {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def run(script, args, timeout=600):
    return subprocess.run(
        [sys.executable, "-I", str(HERE / script)] + args,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout,
    )


def main():
    network = "--network" in sys.argv
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in FIXTURE.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        # ---- pattern_scan -------------------------------------------------
        p = run("pattern_scan.py", [str(root), "--json"])
        check("pattern_scan runs", p.returncode == 0, p.stderr[-300:])
        found = set()
        if p.returncode == 0:
            findings = json.loads(p.stdout)
            found = {f["rule"] for f in findings}
            check("pattern_scan finds all expected rules",
                  EXPECT_PATTERN <= found,
                  f"missing: {sorted(EXPECT_PATTERN - found)}")
            check("pattern_scan findings carry fingerprints",
                  all(f.get("fingerprint") for f in findings))
        p = run("pattern_scan.py", [str(root), "--fail-on", "HIGH"])
        check("pattern_scan --fail-on HIGH exits 1", p.returncode == 1)

        # ---- secret_scan --------------------------------------------------
        p = run("secret_scan.py", [str(root), "--json"])
        check("secret_scan runs", p.returncode == 0, p.stderr[-300:])
        if p.returncode == 0:
            findings = json.loads(p.stdout)
            rules = {f["rule"] for f in findings}
            check("secret_scan finds all expected rules",
                  EXPECT_SECRET <= rules, f"missing: {sorted(EXPECT_SECRET - rules)}")
            check("secret_scan skips placeholder values",
                  not any((f["file"], f["line"]) in FORBID_SECRET_LINES for f in findings))
            check("secret_scan findings carry fingerprints",
                  all(f.get("fingerprint") for f in findings))

        # ---- xff_sweep ----------------------------------------------------
        p = run("xff_sweep.py", [str(root), "--dry-run"])
        check("xff_sweep dry-run finds the XFF site",
              p.returncode == 0 and "1 replacements" in p.stdout, p.stdout[-200:])
        check("xff_sweep dry-run does not modify files",
              'split(",")[0].strip()' in (root / "src/app.py").read_text(encoding="utf-8"))

        # ---- scan.py orchestrator (offline) -------------------------------
        base_json = root / "scan1.json"
        p = run("scan.py", [str(root), "--no-network", "--out", str(base_json)])
        check("scan.py runs offline", p.returncode == 0, p.stderr[-300:])
        if p.returncode == 0:
            report = json.loads(p.stdout)
            check("scan.py schema", report.get("schema") == "hfs-scan/1")
            check("scan.py stack discovery sees languages",
                  {"python", "php", "javascript"} <= set(report["stack"]["languages"]))
            check("scan.py stack discovery sees Dockerfile + base image",
                  report["stack"]["dockerfiles"] and
                  "python:latest" in report["stack"]["base_images"])
            check("scan.py merges pattern + secret findings",
                  report["summary"]["by_source"]["pattern"] >= 20 and
                  report["summary"]["by_source"]["secret"] >= 4,
                  str(report["summary"]))
            check("scan.py reports no tool errors", not report["errors"],
                  str(report["errors"]))

            # baseline diff: second run vs first = nothing new, nothing resolved
            p2 = run("scan.py", [str(root), "--no-network", "--baseline", str(base_json)])
            if p2.returncode == 0:
                r2 = json.loads(p2.stdout)
                check("scan.py baseline diff is stable",
                      r2["diff"]["new"] == [] and r2["diff"]["resolved"] == [],
                      str({k: r2["diff"][k] for k in ("new", "resolved")})[:200])
            else:
                check("scan.py baseline run", False, p2.stderr[-300:])

            # suppression: ignore one fingerprint, expect suppressed == 1
            fp0 = report["findings"][0]["fingerprint"]
            (root / ".scanignore.json").write_text(
                json.dumps({"ignore": [{"fingerprint": fp0, "reason": "selftest"}]}),
                encoding="utf-8")
            p3 = run("scan.py", [str(root), "--no-network"])
            if p3.returncode == 0:
                r3 = json.loads(p3.stdout)
                check("scan.py suppression via .scanignore.json",
                      r3["summary"]["suppressed"] == 1 and
                      r3["summary"]["total"] == report["summary"]["total"] - 1)
            else:
                check("scan.py suppression run", False, p3.stderr[-300:])

            # fail-on gate
            p4 = run("scan.py", [str(root), "--no-network", "--fail-on", "CRITICAL"])
            check("scan.py --fail-on CRITICAL exits 1", p4.returncode == 1)

        # ---- osv_scan (network, optional) ---------------------------------
        if network:
            p = run("osv_scan.py", [str(root / "requirements.txt")])
            ok = p.returncode == 0 and "requests==2.19.1" in p.stdout
            check("osv_scan finds known CVEs for requests==2.19.1 (network)",
                  ok, p.stderr[-300:])
        else:
            print("[skip] osv_scan network check (pass --network to include)")

    print()
    if failures:
        print(f"SELF-TEST FAILED: {len(failures)} check(s): {failures}")
        sys.exit(1)
    print("SELF-TEST PASSED")


if __name__ == "__main__":
    main()
