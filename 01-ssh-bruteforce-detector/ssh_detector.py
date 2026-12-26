"""Detect SSH brute-force, password-spraying and likely compromises in auth.log."""
import argparse
import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

LINE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd(?:-session)?\[\d+\]:\s"
    r"(?P<result>Failed|Accepted)\s\S+\sfor\s(?:invalid user\s)?(?P<user>.*?)\sfrom\s(?P<ip>\S+)\sport\s\d+"
)


def parse(lines, year=None):
    """Yield (time, success, user, ip). Syslog omits the year, so one is supplied."""
    year = year or datetime.now().year
    for line in lines:
        m = LINE.match(line)
        if m:
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            yield ts, m["result"] == "Accepted", m["user"], m["ip"]


def detect(events, threshold=5, window_minutes=10, spray_users=4):
    """Return one finding per suspicious IP, based on a sliding time window."""
    window = timedelta(minutes=window_minutes)
    recent = defaultdict(deque)
    findings = {}
    for ts, success, user, ip in events:
        q = recent[ip]
        while q and ts - q[0][0] > window:
            q.popleft()
        if success:
            if len(q) >= threshold:
                findings[ip].update(type="possible_compromise", severity="critical", compromised_user=user)
            continue
        q.append((ts, user))
        if len(q) >= threshold:
            users = {u for _, u in q}
            f = findings.setdefault(ip, {"ip": ip, "type": "brute_force", "severity": "medium",
                                         "first_seen": q[0][0].isoformat(), "peak_failures": 0})
            f["peak_failures"] = max(f["peak_failures"], len(q))
            if f["severity"] != "critical" and len(users) >= spray_users:
                f.update(type="password_spray", severity="high")
    order = {"critical": 0, "high": 1, "medium": 2}
    return sorted(findings.values(), key=lambda f: (order[f["severity"]], f["ip"]))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failures in the window that raise an alert")
    p.add_argument("--window", type=int, default=10, help="window in minutes")
    p.add_argument("--year", type=int, help="year of the log (default: this year)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.threshold < 1:
        p.error("--threshold must be at least 1")
    with open(a.logfile, encoding="utf-8", errors="replace") as fh:
        findings = detect(parse(fh, a.year), a.threshold, a.window)
    if a.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            extra = f" (logged in as {f['compromised_user']})" if "compromised_user" in f else ""
            print(f"[{f['severity'].upper()}] {f['ip']}: {f['type']}, {f['peak_failures']} failures{extra}")
        print(f"{len(findings)} suspicious IP(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
