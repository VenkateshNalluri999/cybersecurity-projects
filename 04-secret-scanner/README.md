# Secret Scanner

Scans source code for committed API keys, tokens and private keys.

## Features

- Rules for AWS, GitHub, Slack, Google and Stripe credentials
- Entropy check for generic `password = "..."` assignments
- Always redacts matches; exit code 1 suits CI and pre-commit hooks

## Usage

```
python secret_scanner.py .
```

Output:

```
0 potential secret(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Scans current files, not Git history. Mark a false positive with `secret-scanner:ignore`.

## Tests

```
python -m unittest
```
