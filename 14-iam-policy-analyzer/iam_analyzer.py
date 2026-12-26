"""Find over-permissive statements in AWS IAM and resource policies. Works offline on JSON files."""
import argparse
import json
import sys
from fnmatch import fnmatchcase

ESCALATION = ["iam:PassRole", "iam:CreateAccessKey", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
              "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy", "iam:PutUserPolicy",
              "iam:PutRolePolicy", "iam:PutGroupPolicy", "iam:AddUserToGroup", "iam:UpdateAssumeRolePolicy",
              "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def analyze(policy):
    out = []
    if not isinstance(policy, dict) or "Statement" not in policy:
        raise ValueError("not a policy document: no Statement")
    for index, s in enumerate(as_list(policy["Statement"])):
        if s.get("Effect") != "Allow":
            continue
        name = s.get("Sid") or f"#{index + 1}"
        actions, resources = as_list(s.get("Action")), as_list(s.get("Resource"))
        # A condition can narrow access, so findings are kept but rated one step lower.
        conditional = bool(s.get("Condition"))

        def add(severity, message):
            if conditional:
                severity = {"critical": "high", "high": "medium"}.get(severity, "low")
                message += " (limited by a Condition: review it)"
            out.append((severity, name, message))

        principal = s.get("Principal")
        public = principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS")))
        if public:
            add("critical", "anyone can use this: Principal is '*'")
        if "NotPrincipal" in s:
            add("high", "Allow with NotPrincipal grants access to everyone not listed")
        if "NotAction" in s:
            add("high", "Allow with NotAction grants every action not listed")
        full = any(a in ("*", "*:*") for a in actions)
        any_resource = "*" in resources
        if full:
            add("critical" if any_resource else "high",
                "full administrator access" if any_resource else "every action is allowed on the listed resources")
            continue
        for a in actions:
            if a.endswith(":*"):
                add("high" if any_resource else "medium", f"service-wide wildcard {a}")
        if any_resource:
            hits = [e for e in ESCALATION if any(fnmatchcase(e.lower(), a.lower()) for a in actions)]
            if hits:
                shown = ", ".join(hits[:3]) + (f" and {len(hits) - 3} more" if len(hits) > 3 else "")
                add("high", f"privilege escalation risk on all resources: {shown}")
    order = ["critical", "high", "medium", "low"]
    return sorted(out, key=lambda f: order.index(f[0]))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("policy")
    a = p.parse_args(argv)
    try:
        with open(a.policy, encoding="utf-8") as fh:
            findings = analyze(json.load(fh))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for severity, name, message in findings:
        print(f"[{severity.upper()}] {name}: {message}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
