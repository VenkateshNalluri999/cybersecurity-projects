"""Small Sigma-inspired engine: run JSON detection rules over JSON Lines event logs."""
import argparse
import json
import re
import sys
from pathlib import Path

LEVELS = ["low", "medium", "high", "critical"]
OPERATORS = {
    "equals": lambda actual, want: actual.lower() == want.lower(),
    "contains": lambda actual, want: want.lower() in actual.lower(),
    "startswith": lambda actual, want: actual.lower().startswith(want.lower()),
    "endswith": lambda actual, want: actual.lower().endswith(want.lower()),
    "re": lambda actual, want: re.search(want, actual, re.I) is not None,
}


def validate(rule):
    for key in ("id", "title", "level", "match"):
        if key not in rule:
            raise ValueError(f"rule {rule.get('id', '?')} has no '{key}'")
    if rule["level"] not in LEVELS:
        raise ValueError(f"rule {rule['id']}: unknown level {rule['level']}")
    if not rule["match"]:
        raise ValueError(f"rule {rule['id']}: 'match' is empty")
    for block in (rule["match"], rule.get("exclude", {})):
        for field in block:
            op = field.partition("|")[2] or "equals"
            if op not in OPERATORS:
                raise ValueError(f"rule {rule['id']}: unknown operator {op}")
    return rule


def lookup(event, path):
    for key in path.split("."):
        if not isinstance(event, dict) or key not in event:
            return None
        event = event[key]
    return event


def block_matches(event, block):
    """All fields must match. A list of wanted values means any of them."""
    for field, wanted in block.items():
        path, _, op = field.partition("|")
        actual = lookup(event, path)
        if actual is None:
            return False
        options = wanted if isinstance(wanted, list) else [wanted]
        if not any(OPERATORS[op or "equals"](str(actual), str(w)) for w in options):
            return False
    return True


def run(rules, events):
    for number, event in events:
        for rule in rules:
            if block_matches(event, rule["match"]) and not (rule.get("exclude") and block_matches(event, rule["exclude"])):
                yield {"line": number, "id": rule["id"], "title": rule["title"], "level": rule["level"],
                       "attack": rule.get("attack", ""), "event": event}


def load_rules(directory):
    rules = [validate(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(Path(directory).glob("*.json"))]
    if not rules:
        raise ValueError(f"no rules found in {directory}")
    return rules


def read_events(lines):
    for number, line in enumerate(lines, 1):
        if line.strip():
            try:
                yield number, json.loads(line)
            except json.JSONDecodeError:
                print(f"warning: line {number} is not valid JSON, skipped", file=sys.stderr)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("events")
    p.add_argument("--rules", default=str(Path(__file__).parent / "rules"))
    p.add_argument("--min-level", choices=LEVELS, default="low")
    a = p.parse_args(argv)
    try:
        rules = [r for r in load_rules(a.rules) if LEVELS.index(r["level"]) >= LEVELS.index(a.min_level)]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    with open(a.events, encoding="utf-8") as fh:
        alerts = list(run(rules, read_events(fh)))
    for alert in alerts:
        print(f"line {alert['line']}: [{alert['level'].upper()}] {alert['title']} ({alert['attack']})")
    print(f"{len(alerts)} alert(s)")
    return 1 if alerts else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
