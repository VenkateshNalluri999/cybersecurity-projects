# Port Auditor

Finds open TCP ports on your own hosts that are not on an allowlist.

## Features

- Refuses public addresses by design
- Explains why common risky services matter
- Concurrent checks with short timeouts

## Usage

```
python port_auditor.py 127.0.0.1 --allow 443
python port_auditor.py 192.168.1.10 --ports 1-1024
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

TCP only. Scan only systems you own or have permission to test.

## Tests

```
python -m unittest
```
