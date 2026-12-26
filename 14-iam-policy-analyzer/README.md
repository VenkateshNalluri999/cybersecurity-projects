# AWS IAM Policy Analyzer

Finds over-permissive statements in AWS policies, offline.

## Features

- Detects administrator access, service wildcards and public principals
- Flags known privilege-escalation actions, even through wildcards
- Explains the risk of NotAction and NotPrincipal

## Usage

```
python iam_analyzer.py samples/risky-policy.json
```

Output:

```
[CRITICAL] Admin: full administrator access
[HIGH] Deploy: privilege escalation risk on all resources: iam:PassRole
[MEDIUM] Storage: service-wide wildcard s3:*
3 finding(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Looks at one policy at a time. It does not evaluate Deny statements, boundaries or SCPs.

## Tests

```
python -m unittest
```
