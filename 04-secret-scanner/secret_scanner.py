"""Scan source trees for committed credentials. Matches are always redacted in output."""
import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

RULES = {
    "aws-access-key": re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b"),
    "github-token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    "slack-token": re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})"),
    "google-api-key": re.compile(r"\b(AIza[A-Za-z0-9_-]{35})"),
    "stripe-live-key": re.compile(r"\b([sr]k_live_[A-Za-z0-9]{20,})"),
    "private-key": re.compile(r"(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----)"),
}
GENERIC = re.compile(
    r"""(?i)(?:secret|token|passw(?:or)?d|api_?key)[\w-]*["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000


def entropy(text):
    return -sum(c / len(text) * math.log2(c / len(text)) for c in Counter(text).values())


def redact(secret):
    return f"{secret[:4]}...({len(secret)} chars)"


def scan_text(text, name="<text>"):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        if "secret-scanner:ignore" in line:
            continue
        hits = [(rule, m[1]) for rule, rx in RULES.items() for m in rx.finditer(line)]
        if not hits:  # specific rules win over the generic one
            hits = [("high-entropy-assignment", m[1]) for m in GENERIC.finditer(line) if entropy(m[1]) >= 3.5]
        findings += [{"file": name, "line": number, "rule": r, "match": redact(s)} for r, s in hits]
    return findings


def scan_path(root):
    root = Path(root)
    if root.is_file():
        files = [root]
    else:
        files = []
        for base, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            files += [Path(base) / n for n in sorted(names)]
    findings = []
    for path in files:
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError as exc:
            print(f"warning: skipped {path}: {exc}", file=sys.stderr)
            continue
        if b"\0" not in data:
            findings += scan_text(data.decode("utf-8", "replace"), path.as_posix())
    return findings


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if not Path(a.path).exists():
        p.error("path does not exist")
    findings = scan_path(a.path)
    if a.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"{f['file']}:{f['line']}: {f['rule']}: {f['match']}")
        print(f"{len(findings)} potential secret(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
