"""Audit HTTP security headers for a site you run, or from a saved header file."""
import argparse
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit


def audit(headers, https=True):
    """headers: list of (name, value). Returns [(severity, message)]."""
    h = {}
    cookies = []
    for name, value in headers:
        if name.lower() == "set-cookie":
            cookies.append(value)
        else:
            h[name.lower()] = value
    out = []
    if https:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", h.get("strict-transport-security", ""), re.I)
        if not m:
            out.append(("high", "Strict-Transport-Security is missing"))
        elif int(m[1]) < 15552000:
            out.append(("medium", "HSTS max-age is under 180 days"))
    else:
        out.append(("high", "site was served over plain HTTP"))
    csp = {}
    for directive in h.get("content-security-policy", "").lower().split(";"):
        parts = directive.split()
        if parts:
            csp.setdefault(parts[0], parts[1:])
    if not csp:
        out.append(("high", "Content-Security-Policy is missing"))
    else:
        scripts = csp.get("script-src", csp.get("default-src"))
        if scripts is None:
            out.append(("medium", "CSP does not restrict scripts"))
        else:
            strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
            if "'unsafe-inline'" in scripts and not strict:
                out.append(("medium", "CSP allows 'unsafe-inline' scripts"))
            if "'unsafe-eval'" in scripts:
                out.append(("medium", "CSP allows 'unsafe-eval'"))
            if "*" in scripts:
                out.append(("medium", "CSP allows scripts from any host"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(("medium", "X-Content-Type-Options is not 'nosniff'"))
    if "frame-ancestors" not in csp and h.get("x-frame-options", "").upper() not in ("DENY", "SAMEORIGIN"):
        out.append(("medium", "no clickjacking protection"))
    if "referrer-policy" not in h:
        out.append(("low", "Referrer-Policy is missing"))
    if re.search(r"\d", h.get("server", "")) or "x-powered-by" in h:
        out.append(("low", "server software details are disclosed"))
    for c in cookies:
        attrs = {a.strip().split("=")[0].lower() for a in c.split(";")[1:]}
        missing = [n for n in ("Secure", "HttpOnly", "SameSite") if n.lower() not in attrs]
        if missing:
            out.append(("medium", f"cookie '{c.split('=')[0].strip()}' lacks {', '.join(missing)}"))
    return out


def grade(findings):
    penalty = sum({"high": 25, "medium": 10, "low": 5}[s] for s, _ in findings)
    return next(g for limit, g in ((0, "A"), (15, "B"), (35, "C"), (60, "D"), (10**9, "F")) if penalty <= limit)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "header-auditor"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.headers.items(), r.url
    except urllib.error.HTTPError as exc:  # error pages have headers worth auditing too
        with exc:
            return exc.headers.items(), exc.url


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--url")
    g.add_argument("--file", help="saved headers, one 'Name: value' per line (assumed HTTPS)")
    a = p.parse_args(argv)
    if a.url:
        if urlsplit(a.url).scheme not in ("http", "https"):
            p.error("URL must start with http:// or https://")
        try:
            headers, final = fetch(a.url)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        https = final.startswith("https:")
    else:
        with open(a.file, encoding="utf-8") as fh:
            headers = [tuple(s.strip() for s in line.split(":", 1)) for line in fh if ":" in line]
        https = True
    findings = audit(headers, https)
    print(f"Grade: {grade(findings)}")
    for severity, message in findings:
        print(f"  [{severity.upper()}] {message}")
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
