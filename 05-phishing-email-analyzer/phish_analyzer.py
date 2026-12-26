"""Triage a saved .eml file for phishing indicators. Never opens links or attachments."""
import argparse
import ipaddress
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

RISKY_EXT = {".exe", ".js", ".vbs", ".scr", ".bat", ".cmd", ".ps1", ".hta", ".iso", ".lnk", ".docm", ".xlsm", ".html"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"}
URGENT = re.compile(r"(?i)\b(urgent|immediately|suspended|verify your account|within 24 hours|unusual activity|password expires)\b")
URL = re.compile(r"https?://[^\s<>\"')]+", re.I)


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href") or "", ""

    def handle_data(self, data):
        if self._href is not None:
            self._text += data

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, self._text.strip()))
            self._href = None


def host(url):
    try:
        return (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def domain(header):
    return parseaddr(str(header or ""))[1].rpartition("@")[2].lower()


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def analyze(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    found = []

    def add(points, message):
        if (points, message) not in found:
            found.append((points, message))

    sender = domain(msg["From"])
    for name in ("Reply-To", "Return-Path"):
        other = domain(msg[name])
        if other and other != sender:
            add(20 if name == "Reply-To" else 10, f"{name} domain {other} differs from sender {sender}")
    auth = " ".join(map(str, msg.get_all("Authentication-Results", []))).lower()
    for check in ("spf", "dkim", "dmarc"):
        if re.search(rf"\b{check}=(fail|softfail)\b", auth):
            add(20, f"{check.upper()} failed")

    text = ""
    links = []
    for part in msg.walk():
        filename = part.get_filename()
        if filename:
            ext = "." + filename.lower().rpartition(".")[2]
            if ext in RISKY_EXT:
                add(30, f"risky attachment: {filename}")
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except (LookupError, ValueError):
                body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            text += "\n" + body
            if part.get_content_subtype() == "html":
                parser = Links()
                parser.feed(body)
                links += parser.links
            else:
                links += [(u, "") for u in URL.findall(body)]
    for href, label in links:
        target = host(href)
        if is_ip(target):
            add(25, f"link points to a raw IP address: {target}")
        if target in SHORTENERS:
            add(10, f"link uses a URL shortener: {target}")
        if target.startswith("xn--") or ".xn--" in target:
            add(25, f"link uses a punycode domain: {target}")
        shown = URL.match(label)
        if shown and target and host(shown[0]) != target:
            add(30, f"link text shows {host(shown[0])} but goes to {target}")
    phrases = sorted({m.lower() for m in URGENT.findall(f"{msg['Subject'] or ''} {text}")})
    if phrases:
        add(10, "urgent language: " + ", ".join(phrases))
    score = min(100, sum(p for p, _ in found))
    verdict = "likely phishing" if score >= 60 else "suspicious" if score >= 25 else "low risk"
    return {"subject": str(msg["Subject"] or ""), "score": score, "verdict": verdict, "indicators": [m for _, m in found]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("eml")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    with open(a.eml, "rb") as fh:
        r = analyze(fh.read())
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"{r['verdict'].upper()} (score {r['score']}/100): {r['subject']}")
        for i in r["indicators"]:
            print(f"  - {i}")
    return 1 if r["score"] >= 25 else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
