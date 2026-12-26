"""Find attack attempts in Apache or Nginx access logs (combined format)."""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
                  r'(?: "(?:[^"\\]|\\.)*" "(?P<agent>(?:[^"\\]|\\.)*)")?')
SIGNATURES = {
    "sql-injection": r"\bunion(\s|/\*.*?\*/)+((all|distinct)(\s|/\*.*?\*/)+)?select\b|"
                     r"'\s*(or|and)\s+['\d].*=|\b(sleep|benchmark)\s*\(|;\s*drop\s+table",
    "cross-site-scripting": r"<\s*script|javascript:|\bon(error|load|click)\s*=",
    "path-traversal": r"(\.\.[/\\]){2,}|/etc/passwd|\bwin\.ini\b",
    "command-injection": r"[;|`]\s*(cat|id|whoami|wget|curl|nc|bash|sh)\b|\$\((id|whoami|curl|wget)",
    "log4shell": r"\$\{\s*(jndi|lower|upper|env|::-)",
    "sensitive-file": r"/\.(env|git|aws|htpasswd)\b|/wp-config\.php",
}
COMPILED = {k: re.compile(v, re.I) for k, v in SIGNATURES.items()}
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan", re.I)


def decode(text, rounds=3):
    """Undo repeated URL encoding, a common filter evasion."""
    for _ in range(rounds):
        new = unquote_plus(text)
        if new == text:
            break
        text = new
    return text


def analyze(lines, scan_404=20):
    hits, skipped, not_found = [], 0, Counter()
    for number, line in enumerate(lines, 1):
        m = LINE.match(line)
        if not m:
            skipped += bool(line.strip())
            continue
        agent, status = m["agent"] or "", int(m["status"])
        request = decode(m["request"])
        kinds = [k for k, rx in COMPILED.items() if rx.search(request)]
        if "log4shell" not in kinds and COMPILED["log4shell"].search(agent):
            kinds.append("log4shell")
        if SCANNERS.search(agent):
            kinds.append("scanner-user-agent")
        not_found[m["ip"]] += status == 404
        for kind in kinds:
            hits.append({"line": number, "ip": m["ip"], "type": kind, "status": status, "request": request[:200]})
    by_ip = defaultdict(Counter)
    for h in hits:
        by_ip[h["ip"]][h["type"]] += 1
    for ip, count in not_found.items():
        if count >= scan_404:
            by_ip[ip]["content-discovery"] = count
    return {"hits": hits, "by_ip": {ip: dict(c) for ip, c in by_ip.items()}, "unparsed_lines": skipped}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--scan-404", type=int, default=20, help="404 responses that suggest scanning")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    with open(a.logfile, encoding="utf-8", errors="replace") as fh:
        r = analyze(fh, a.scan_404)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        for h in r["hits"]:
            note = "  <- server answered 2xx, investigate" if 200 <= h["status"] < 300 else ""
            # ascii() keeps control characters in hostile requests from reaching the terminal
            print(f"line {h['line']}: {h['ip']} {h['type']} [{h['status']}] {ascii(h['request'])}{note}")
        for ip, kinds in r["by_ip"].items():
            print(f"{ip}: " + ", ".join(f"{k} x{n}" for k, n in kinds.items()))
        print(f"{len(r['by_ip'])} suspicious IP(s), {r['unparsed_lines']} unparsed line(s)")
    return 1 if r["by_ip"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
