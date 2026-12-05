#!/usr/bin/env python3
"""Live-site security posture probe. Stdlib only (run with python -I).

ONLY run this against sites you operate or are explicitly authorized to test.
It is read-only (about ten GET requests, no fuzzing, no exploitation), but it
is still an active probe of a live host.

Usage:
    python -I site_probe.py <https://example.com> [--json]

Checks what the repo can't show — the deployed posture:
  - security headers: HSTS, CSP (flags Report-Only), X-Content-Type-Options,
    X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy
  - cookie flags on Set-Cookie: Secure, HttpOnly, SameSite
  - CORS: does the server reflect an arbitrary Origin (with credentials)?
  - version disclosure in Server / X-Powered-By
  - exposed files: /.git/HEAD, /.git/config, /.env, /server-status
  - http -> https redirect
"""
import json
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

UA = "hfs-site-probe/1.0 (read-only security posture check)"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, extra_headers=None, follow_redirects=True, timeout=15):
    """Return (status, headers-dict, body[:4096]) or (None, {}, error-string)."""
    handlers = [] if follow_redirects else [NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(extra_headers or {})})
    try:
        with opener.open(req, timeout=timeout) as res:
            return res.status, dict(res.headers), res.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), (e.read(4096).decode("utf-8", "replace")
                                         if e.fp else "")
    except (urllib.error.URLError, ssl.SSLError, OSError, TimeoutError) as e:
        return None, {}, str(e)


def finding(rule, severity, title, detail=""):
    return {"rule": rule, "severity": severity, "title": title, "detail": detail}


def check_headers(headers, scheme, findings):
    h = {k.lower(): v for k, v in headers.items()}
    if scheme == "https" and "strict-transport-security" not in h:
        findings.append(finding("HDR-HSTS", "MEDIUM", "No Strict-Transport-Security header"))
    if "content-security-policy" in h:
        pass
    elif "content-security-policy-report-only" in h:
        findings.append(finding("HDR-CSP-RO", "LOW",
                                "CSP is Report-Only (not enforced)",
                                h["content-security-policy-report-only"][:200]))
    else:
        findings.append(finding("HDR-CSP", "MEDIUM", "No Content-Security-Policy header"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(finding("HDR-NOSNIFF", "LOW", "No X-Content-Type-Options: nosniff"))
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        findings.append(finding("HDR-FRAME", "MEDIUM",
                                "No clickjacking protection (X-Frame-Options / frame-ancestors)"))
    if "referrer-policy" not in h:
        findings.append(finding("HDR-REFERRER", "LOW", "No Referrer-Policy header"))
    if "permissions-policy" not in h:
        findings.append(finding("HDR-PERMISSIONS", "INFO", "No Permissions-Policy header"))
    for name in ("server", "x-powered-by"):
        val = h.get(name, "")
        if any(c.isdigit() for c in val):
            findings.append(finding("HDR-VERSION", "LOW",
                                    f"Version disclosure in {name} header", val[:100]))
    if "unsafe-inline" in csp and "script-src" in csp:
        findings.append(finding("HDR-CSP-INLINE", "LOW",
                                "CSP allows unsafe-inline scripts", csp[:200]))


def check_cookies(headers, findings):
    cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
    for c in cookies:
        name = c.split("=", 1)[0].strip()
        lc = c.lower()
        missing = [flag for flag, present in (
            ("Secure", "secure" in lc),
            ("HttpOnly", "httponly" in lc),
            ("SameSite", "samesite" in lc),
        ) if not present]
        if missing:
            findings.append(finding("COOKIE-FLAGS", "MEDIUM",
                                    f"Cookie '{name}' missing {', '.join(missing)}",
                                    c[:120]))


def check_cors(base, findings):
    evil = "https://evil.example"
    status, headers, _ = fetch(base, {"Origin": evil})
    if status is None:
        return
    h = {k.lower(): v for k, v in headers.items()}
    acao = h.get("access-control-allow-origin", "")
    creds = h.get("access-control-allow-credentials", "").lower() == "true"
    if acao == evil and creds:
        findings.append(finding("CORS-REFLECT-CREDS", "HIGH",
                                "Arbitrary Origin reflected WITH credentials",
                                "Any site can read authenticated responses."))
    elif acao == evil:
        findings.append(finding("CORS-REFLECT", "MEDIUM",
                                "Arbitrary Origin reflected (no credentials)"))
    elif acao == "*" and creds:
        findings.append(finding("CORS-WILDCARD-CREDS", "HIGH",
                                "Wildcard CORS with credentials"))


EXPOSED = [
    ("/.git/HEAD", lambda b: b.startswith("ref:"), "CRITICAL",
     "Git repository exposed (.git/HEAD) - source and history downloadable"),
    ("/.git/config", lambda b: "[core]" in b, "CRITICAL",
     "Git repository exposed (.git/config)"),
    ("/.env", lambda b: any(line.strip() and "=" in line and " " not in line.split("=", 1)[0]
                            for line in b.splitlines()[:10]), "CRITICAL",
     "Environment file exposed (/.env)"),
    ("/server-status", lambda b: "Server Status" in b, "MEDIUM",
     "Server status page exposed"),
]


def check_exposed(base, findings):
    for path, verify, sev, title in EXPOSED:
        status, headers, body = fetch(base.rstrip("/") + path)
        if status == 200 and verify(body):
            findings.append(finding("EXPOSED" + path.replace("/", "-").upper(),
                                    sev, title, f"{base.rstrip('/')}{path}"))


def check_https_redirect(base, findings):
    parts = urlsplit(base)
    if parts.scheme != "https":
        findings.append(finding("NO-HTTPS", "HIGH", "Probed over plain http",
                                "Re-run with the https URL if one exists."))
        return
    http_url = urlunsplit(("http", parts.netloc, parts.path or "/", "", ""))
    status, headers, _ = fetch(http_url, follow_redirects=False)
    if status is None:
        return  # port 80 closed - fine
    loc = {k.lower(): v for k, v in headers.items()}.get("location", "")
    if status in (301, 302, 307, 308) and loc.startswith("https://"):
        return
    findings.append(finding("HTTP-NO-REDIRECT", "MEDIUM",
                            f"http:// does not redirect to https (status {status})"))


def main():
    argv = sys.argv[1:]
    as_json = "--json" in argv
    urls = [a for a in argv if not a.startswith("--")]
    if not urls:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    base = urls[0]
    if not base.startswith(("http://", "https://")):
        base = "https://" + base

    print(f"# probing {base} (read-only; only probe sites you operate)", file=sys.stderr)
    findings = []
    status, headers, body = fetch(base)
    if status is None:
        print(f"error: could not reach {base}: {body}", file=sys.stderr)
        sys.exit(2)

    check_headers(headers, urlsplit(base).scheme, findings)
    check_cookies(headers, findings)
    check_cors(base, findings)
    check_exposed(base, findings)
    check_https_redirect(base, findings)

    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    if as_json:
        print(json.dumps({"target": base, "status": status, "findings": findings}, indent=2))
    else:
        for f in findings:
            detail = f" - {f['detail']}" if f["detail"] else ""
            print(f"[{f['severity']}] {f['rule']} {f['title']}{detail}")
        print(f"\n# {len(findings)} finding(s) for {base} (status {status})", file=sys.stderr)


if __name__ == "__main__":
    main()
