#!/usr/bin/env python3
"""Heuristic code-level security pattern scan. Stdlib only (run with python -I).

Usage:
    python -I pattern_scan.py <repo-root> [--json] [--min-severity LEVEL]
                                          [--fail-on LEVEL] [--rules]

Greps the tree for known-dangerous patterns in Python, PHP, JS/TS,
Dockerfiles and nginx confs and reports file:line findings with severity,
advice and a stable fingerprint (for diffing runs). --fail-on HIGH exits 1
if any finding at that severity or above exists (CI/agent gating). These are leads, not
verdicts: verify reachability before reporting a finding onward. Designed to
catch the recurring classes of real-world bugs:

  - client IP / auth decisions keyed on spoofable headers (X-Forwarded-For)
  - JWT / OAuth credentials decoded without signature verification
  - SQL built by string interpolation instead of parameters
  - XSS sinks (echo of request data, innerHTML, dangerouslySetInnerHTML)
  - command injection, insecure deserialization, SSRF-ish fetches,
    disabled TLS verification, weak password hashing, permissive CORS,
    debug mode, eval

Skips node_modules/vendor/venv/dist/.git and minified files. Findings in
test paths are tagged [test].
"""
import hashlib
import json
import re
import sys
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):  # never crash on console codepages
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

PY = (".py",)
PHP = (".php", ".phtml", ".inc")
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
ANY = PY + PHP + JS
DOCKER = ("<dockerfile>",)   # matched by filename, not suffix
NGINX = ("<nginx-conf>",)    # *.conf files

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", ".tox", "site-packages",
    "bower_components", "coverage", ".cache",
}
MAX_LINE_LEN = 800  # skip longer lines (minified / generated)

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def R(id, severity, exts, pattern, title, advice, exclude=None, flags=re.IGNORECASE):
    return {
        "id": id, "severity": severity, "exts": exts,
        "re": re.compile(pattern, flags),
        "exclude": re.compile(exclude, re.IGNORECASE) if exclude else None,
        "title": title, "advice": advice,
    }


RULES = [
    # ---- spoofable client identity -------------------------------------
    R("XFF-PY", "HIGH", PY,
      r'headers(\.get\(|\[)\s*["\'](x-forwarded-for|x-real-ip|x-client-ip|forwarded)["\']',
      "Client IP read from spoofable header",
      "Rate limits, bans or ACLs keyed on this are bypassable: the client sets the "
      "header. Use the trusted-proxy-supplied value (e.g. CF-Connecting-IP behind "
      "Cloudflare) via one audited helper, or the socket peer address."),
    R("XFF-PHP", "HIGH", PHP,
      r'\$_SERVER\s*\[\s*["\']HTTP_(X_FORWARDED_FOR|X_REAL_IP|CLIENT_IP|FORWARDED)["\']',
      "Client IP read from spoofable header",
      "Same as XFF-PY: attacker-controlled unless a trusted proxy strips/sets it. "
      "Prefer REMOTE_ADDR or the trusted proxy header via one audited helper."),
    R("XFF-JS", "HIGH", JS,
      r'(headers\s*\[\s*["\']x-forwarded-for["\']|headers\.get\(\s*["\']x-forwarded-for["\']|req\.ips?\b)',
      "Client IP read from spoofable header",
      "Verify the proxy chain actually sets/strips this header (Express 'trust proxy'); "
      "otherwise rate limits and bans keyed on it are bypassable.",
      exclude=r'trust[\s_-]*proxy'),

    # ---- tokens / credentials accepted unverified ----------------------
    R("JWT-PY-NOVERIFY", "CRITICAL", PY,
      r'(verify_signature["\']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False)',
      "JWT decoded with signature verification disabled",
      "Anyone can mint a token. Verify the signature and pin algorithms."),
    R("JWT-MANUAL", "CRITICAL", ANY,
      r'(b64decode|base64|atob)\s*\([^)]*\.split\(\s*["\']\.["\']\s*\)',
      "JWT/ID-token payload parsed by hand (base64 of a dot-split segment)",
      "Decoding a token's payload is not verifying it: the client can forge any "
      "claims. OAuth/OIDC credentials must go through signature verification "
      "(e.g. google.oauth2.id_token.verify_oauth2_token) before any claim is trusted."),
    R("JWT-JS-DECODE", "HIGH", JS,
      r'\bjwt\.decode\s*\(|jwt_decode\s*\(|jwtDecode\s*\(',
      "jwt.decode() used (decodes WITHOUT verifying)",
      "In jsonwebtoken/jwt-decode, decode() skips signature checks. Server-side "
      "trust decisions must use verify() with pinned algorithms.",
      exclude=r'//|/\*|client[- ]side|display'),
    R("TLS-PY", "HIGH", PY,
      r'verify\s*=\s*False',
      "TLS certificate verification disabled",
      "MITM-able. Remove, or pin the internal CA instead."),
    R("TLS-JS", "HIGH", JS,
      r'(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED)',
      "TLS certificate verification disabled",
      "MITM-able. Remove, or pin the internal CA instead."),

    # ---- SQL injection --------------------------------------------------
    R("SQLI-PY-FSTR", "HIGH", PY,
      r'\.(execute|executemany)\s*\(\s*f["\']',
      "SQL executed from an f-string",
      "Parameterize values (%s / :name placeholders); allowlist identifiers."),
    R("SQLI-PY-CONCAT", "MEDIUM", PY,
      r'\.(execute|executemany)\s*\(\s*["\'][^"\']*["\']\s*(%|\.format\(|\+)',
      "SQL executed from % / .format() / concatenation",
      "Parameterize values; allowlist identifiers. Verify the interpolated part "
      "is not user-controlled before dismissing."),
    R("SQLI-PHP-REQ", "CRITICAL", PHP,
      r'(mysqli_query|->query|->exec|->prepare)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)',
      "Request data concatenated straight into SQL",
      "Classic SQLi. Use prepared statements with bound parameters."),
    R("SQLI-PHP-INTERP", "MEDIUM", PHP,
      r'(mysqli_query|->query|->exec)\s*\(\s*[^,)]*(["\'][^"\']*\$\w|\.\s*\$\w)',
      "SQL built by string interpolation/concatenation",
      "Check the variables' provenance; prefer prepared statements everywhere.",
      flags=0),
    R("SQLI-JS-TPL", "HIGH", JS,
      r'\.(query|execute)\s*\(\s*`[^`]*\$\{',
      "SQL executed from a template literal",
      "Use parameterized queries ($1 / ? placeholders)."),

    # ---- XSS sinks ------------------------------------------------------
    R("XSS-PHP-ECHO", "HIGH", PHP,
      r'\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)',
      "Request data echoed without escaping",
      "Wrap in htmlspecialchars(..., ENT_QUOTES) (or cast to int) at the point of output.",
      exclude=r'htmlspecialchars|htmlentities|\(int\)|intval|json_encode|urlencode|rawurlencode'),
    R("XSS-JS-INNERHTML", "MEDIUM", JS,
      r'\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(',
      "HTML sink assignment",
      "If any part of the value derives from user/API data, sanitize (DOMPurify) "
      "or build DOM nodes with textContent instead.",
      exclude=r'DOMPurify|sanitize|= *["\'`] *["\'`]'),
    R("XSS-REACT-DANGER", "MEDIUM", JS,
      r'dangerouslySetInnerHTML',
      "dangerouslySetInnerHTML",
      "Must be fed only sanitizer output (DOMPurify with an allowlist), ideally "
      "through one shared component.",
      exclude=r'DOMPurify|sanitize'),

    # ---- command injection ----------------------------------------------
    R("CMD-PY-SHELL", "HIGH", PY,
      r'subprocess\.\w+\([^)]*shell\s*=\s*True',
      "subprocess with shell=True",
      "If any argument derives from user input this is command injection. "
      "Pass an argv list with shell=False."),
    R("CMD-PY-SYSTEM", "MEDIUM", PY,
      r'os\.(system|popen)\s*\(',
      "os.system/os.popen",
      "Shell string execution; prefer subprocess with an argv list."),
    R("CMD-PHP", "HIGH", PHP,
      r'\b(exec|system|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$',
      "Shell execution with a variable",
      "Command injection if the variable is user-influenced; escapeshellarg() "
      "every argument or avoid the shell."),
    R("CMD-JS", "HIGH", JS,
      r'(child_process|execSync|\bexec\s*\(\s*`[^`]*\$\{)',
      "Shell execution (child_process)",
      "Use execFile/spawn with an argv array; never interpolate user input into "
      "a shell string.",
      exclude=r'execFile|spawn'),

    # ---- deserialization / eval -----------------------------------------
    R("DESER-PY-PICKLE", "HIGH", PY,
      r'pickle\.loads?\s*\(',
      "pickle.load on possibly untrusted data",
      "Deserializing untrusted pickle is remote code execution. Use JSON."),
    R("DESER-PY-YAML", "HIGH", PY,
      r'yaml\.load\s*\(',
      "yaml.load without SafeLoader",
      "Use yaml.safe_load (full loader instantiates arbitrary objects).",
      exclude=r'SafeLoader|safe_load'),
    R("DESER-PHP", "HIGH", PHP,
      r'unserialize\s*\([^)]*\$',
      "unserialize of a variable",
      "PHP object injection if user-influenced. Use json_decode."),
    R("EVAL-ANY", "HIGH", ANY,
      r'\beval\s*\(|new\s+Function\s*\(',
      "eval / dynamic code execution",
      "Code injection if any input reaches it. Almost always replaceable."),

    # ---- file / include / SSRF -------------------------------------------
    R("LFI-PHP", "CRITICAL", PHP,
      r'\b(include|include_once|require|require_once)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)',
      "include/require path from request data",
      "Local/remote file inclusion -> code execution. Allowlist page names."),
    R("SSRF-PHP", "HIGH", PHP,
      r'(file_get_contents|curl_init|fopen)\s*\([^)]*\$_(GET|POST|REQUEST)',
      "Fetch/open of a request-supplied URL or path",
      "SSRF/LFI: allowlist schemes+hosts, block internal ranges."),
    R("SSRF-PY", "LOW", PY,
      r'(requests\.(get|post|put|delete|request)|urlopen|httpx\.(get|post|request))\s*\(\s*(f["\']|[a-zA-Z_][\w.]*\s*[,)])',
      "HTTP fetch of a non-literal URL",
      "Only a problem if the URL derives from user input (SSRF). Check provenance; "
      "if user-influenced, allowlist hosts and block internal IP ranges."),
    R("TRAVERSAL-PHP", "HIGH", PHP,
      r'\b(readfile|file_put_contents|unlink|fopen)\s*\([^)]*\$_(GET|POST|REQUEST)',
      "Filesystem op on a request-supplied path",
      "Path traversal; resolve against a base dir and reject '..'."),

    # ---- config / misc ----------------------------------------------------
    R("CORS-PY", "MEDIUM", PY,
      r'allow_origins\s*=\s*\[\s*["\']\*["\']|Access-Control-Allow-Origin["\']?\s*[,:=]\s*["\']\*',
      "Wildcard CORS origin",
      "With credentials this leaks authenticated responses cross-origin; "
      "reflect an allowlist instead."),
    R("CORS-JSPHP", "MEDIUM", PHP + JS,
      r'Access-Control-Allow-Origin["\']?\s*[,:=]\s*["\']?\*',
      "Wildcard CORS origin",
      "With credentials this leaks authenticated responses cross-origin; "
      "reflect an allowlist instead."),
    R("DEBUG-PY", "MEDIUM", PY,
      r'(\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)',
      "Debug mode enabled",
      "Debug consoles/tracebacks leak code and secrets in production. "
      "Gate on an environment variable."),
    R("HASH-WEAK", "MEDIUM", ANY,
      r'\b(md5|sha1)\s*\([^)]*(pass|pwd|secret|token|credential)',
      "Weak hash over credential material",
      "Use bcrypt/argon2 for passwords, SHA-256+ (HMAC) for tokens."),
    R("HEADER-INJ-PHP", "MEDIUM", PHP,
      r'header\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)',
      "Response header from request data",
      "Header injection / open redirect. Validate against an allowlist.",
      exclude=r'urlencode|rawurlencode'),
    R("EXTRACT-PHP", "HIGH", PHP,
      r'extract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
      "extract() over request data",
      "Lets the client overwrite any local variable. Remove."),
    R("MKTEMP-PY", "LOW", PY,
      r'tempfile\.mktemp\s*\(',
      "tempfile.mktemp (race-prone)",
      "Use NamedTemporaryFile / mkstemp."),
    R("REDIRECT-PY", "MEDIUM", PY,
      r'redirect\s*\(\s*request\.(args|GET|POST|values|query_params|form)',
      "Redirect target taken from request data (open redirect)",
      "Validate against an allowlist, or allow relative paths only."),

    # ---- Dockerfile ------------------------------------------------------
    R("DOCKER-CURL-SH", "HIGH", DOCKER,
      r'(curl|wget)\b[^|;&]*\|\s*(ba|z|da)?sh\b',
      "Download piped straight into a shell",
      "Supply-chain risk: pin the artifact and verify a checksum before running it."),
    R("DOCKER-SECRET-ENV", "MEDIUM", DOCKER,
      r'^\s*(ENV|ARG)\s+\w*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)\w*\s*=?\s*\S',
      "Secret baked into image layers via ENV/ARG",
      "ENV/ARG values persist in image history. Inject at runtime or use "
      "BuildKit secret mounts."),
    R("DOCKER-UNPINNED", "LOW", DOCKER,
      r'^\s*FROM\s+\S+:latest\b|^\s*FROM\s+[^\s:@$]+(\s+AS\s+\w+)?\s*$',
      "Unpinned base image (no tag / :latest)",
      "Pin a version tag (ideally a digest) so rebuilds are reproducible and "
      "CVE checks have a target. (A bare stage-name reference is a false positive.)"),
    R("DOCKER-ADD-URL", "MEDIUM", DOCKER,
      r'^\s*ADD\s+https?://',
      "ADD from a remote URL (no integrity check)",
      "Fetch with checksum verification (curl + sha256sum -c) instead."),

    # ---- nginx -----------------------------------------------------------
    R("NGINX-AUTOINDEX", "MEDIUM", NGINX,
      r'\bautoindex\s+on\b',
      "Directory listing enabled",
      "Exposes file inventory (backups, dotfiles). Turn off unless intended."),
    R("NGINX-WEAK-TLS", "HIGH", NGINX,
      r'ssl_protocols[^;]*\b(SSLv2|SSLv3|TLSv1\.1|TLSv1(?![\d.]))',
      "Legacy SSL/TLS protocol enabled",
      "Allow only TLSv1.2 and TLSv1.3."),
    R("NGINX-TOKENS", "LOW", NGINX,
      r'\bserver_tokens\s+on\b',
      "Server version disclosure enabled",
      "Set server_tokens off."),
]


def iter_files(root):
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
                name = e.name.lower()
                if ".min." in name or name.endswith((".map", ".lock")):
                    continue
                yield e


def is_test_path(rel):
    low = rel.lower()
    return ("test" in Path(low).name or "/tests/" in "/" + low.replace("\\", "/") + "/"
            or "/test/" in "/" + low.replace("\\", "/") + "/"
            or "__mocks__" in low or "/spec/" in "/" + low.replace("\\", "/") + "/")


def classify(path):
    """File-type keys this path matches: its suffix plus special name-based kinds."""
    keys = [path.suffix.lower()]
    name = path.name.lower()
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        keys.append("<dockerfile>")
    if name.endswith(".conf"):
        keys.append("<nginx-conf>")
    return keys


def scan(root):
    findings = []
    rules_by_ext = {}
    for rule in RULES:
        for ext in rule["exts"]:
            rules_by_ext.setdefault(ext, []).append(rule)

    for path in iter_files(root):
        rules = []
        for key in classify(path):
            rules.extend(rules_by_ext.get(key, []))
        if not rules:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        tag_test = is_test_path(rel)
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > MAX_LINE_LEN:
                continue
            stripped = line.strip()
            if stripped.startswith(("#", "//", "*", "/*")):
                continue
            for rule in rules:
                if not rule["re"].search(line):
                    continue
                if rule["exclude"] and rule["exclude"].search(line):
                    continue
                findings.append({
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "file": rel,
                    "line": lineno,
                    "code": stripped[:200],
                    "advice": rule["advice"],
                    "test": tag_test,
                })
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["file"], f["line"]))
    # Stable fingerprints (rule + file + code, line-independent so findings
    # survive unrelated edits); duplicates get an occurrence counter.
    seen = {}
    for f in findings:
        base = f"{f['rule']}|{f['file']}|{f['code']}"
        seen[base] = seen.get(base, 0) + 1
        if seen[base] > 1:
            base += f"|{seen[base]}"
        f["fingerprint"] = hashlib.sha1(base.encode()).hexdigest()[:12]
    return findings


def main():
    argv = sys.argv[1:]
    if "--rules" in argv:
        for r in RULES:
            print(f"{r['id']:<18} {r['severity']:<8} {r['title']}")
        return
    as_json = "--json" in argv
    min_sev = "LOW"
    fail_on = None
    if "--min-severity" in argv:
        min_sev = argv[argv.index("--min-severity") + 1].upper()
    if "--fail-on" in argv:
        fail_on = argv[argv.index("--fail-on") + 1].upper()
    opt_values = set()
    for opt in ("--min-severity", "--fail-on"):
        if opt in argv:
            opt_values.add(argv[argv.index(opt) + 1])
    paths = [a for a in argv if not a.startswith("--") and a not in opt_values]
    if not paths:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    root = Path(paths[0])
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        sys.exit(2)

    findings = [f for f in scan(root) if SEV_ORDER[f["severity"]] <= SEV_ORDER.get(min_sev, 3)]

    if as_json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            tag = " [test]" if f["test"] else ""
            print(f"[{f['severity']}] {f['rule']} {f['file']}:{f['line']}{tag} - {f['title']}")
            print(f"    {f['code']}")
            print(f"    -> {f['advice']}")
        counts = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        summary = ", ".join(f"{counts.get(s, 0)} {s.lower()}" for s in SEV_ORDER if counts.get(s))
        print(f"\n# {len(findings)} finding(s): {summary or 'none'}", file=sys.stderr)
        print("# Heuristics only - verify reachability before reporting onward.", file=sys.stderr)

    if fail_on and any(
        SEV_ORDER[f["severity"]] <= SEV_ORDER.get(fail_on, 0) for f in findings
    ):
        sys.exit(1)


if __name__ == "__main__":
    main()
