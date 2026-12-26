"""Extract, refang and defang indicators of compromise from threat reports."""
import argparse
import ipaddress
import json
import re
import sys

URL = re.compile(r"\bhttps?://[^\s<>\"'\]),]+", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
DOMAIN = re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I)
HASHES = {"md5": 32, "sha1": 40, "sha256": 64}
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
FILE_EXT = {"exe", "dll", "txt", "pdf", "doc", "docx", "xls", "xlsx", "zip", "js", "py", "ps1", "bat", "php", "html", "log", "json"}


def refang(text):
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[(?:\.|dot)\]|\((?:\.|dot)\)", ".", text, flags=re.I)
    return re.sub(r"\[(?:@|at)\]", "@", text, flags=re.I).replace("[:]", ":").replace("[://]", "://")


def defang(value):
    return re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]").replace("@", "[@]")


def valid_ip(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def extract(text):
    text = refang(text)
    found = {"url": {u.rstrip(".;:") for u in URL.findall(text)},
             "email": {e.lower() for e in EMAIL.findall(text)},
             "ipv4": {i for i in IPV4.findall(text) if valid_ip(i)},
             "cve": {c.upper() for c in CVE.findall(text)}}
    for name, size in HASHES.items():
        found[name] = {h.lower() for h in re.findall(rf"\b[a-f0-9]{{{size}}}\b", text, re.I)}
    # Drop URL paths first, so that file names inside them are not read as domains.
    hosts_only = re.sub(r"(https?://[^/\s]+)/\S*", r"\1 ", text, flags=re.I)
    found["domain"] = {d.lower() for d in DOMAIN.findall(hosts_only) if d.rpartition(".")[2].lower() not in FILE_EXT}
    return {k: sorted(v) for k, v in sorted(found.items()) if v}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", help="text file, or - for stdin")
    p.add_argument("--json", action="store_true", help="machine-readable output with live (refanged) values")
    a = p.parse_args(argv)
    if a.file == "-":
        text = sys.stdin.read()
    else:
        with open(a.file, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    result = extract(text)
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        for kind, values in result.items():
            for v in values:
                print(f"{kind:7} {defang(v) if kind in ('url', 'email', 'ipv4', 'domain') else v}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
