# SSH Brute-Force Detector

Finds brute-force, password-spraying and likely compromised accounts in `auth.log`.

## Features

- Sliding time window per source IP
- Separates one-account attacks from spraying across many users
- Raises a critical alert when a login succeeds right after a burst of failures

## Usage

```
python ssh_detector.py samples/auth.log --year 2026
```

Output:

```
[CRITICAL] 203.0.113.10: possible_compromise, 6 failures (logged in as root)
[HIGH] 198.51.100.7: password_spray, 5 failures
2 suspicious IP(s)
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Reads classic syslog timestamps only. Attacks spread over many IPs stay below the per-IP threshold.

## Tests

```
python -m unittest
```
