# TLS Certificate Checker

Verifies certificates and warns before they expire.

## Features

- Validates the chain and hostname against system trust
- Reports issuer, expiry date and TLS version
- Checks many hosts in one run

## Usage

```
python tls_checker.py github.com expired.badssl.com
```

Output:

```
[OK] github.com:443 TLSv1.3, issuer Sectigo Limited, expires 2027-01-27
[FAIL] expired.badssl.com:443
  - verification failed: certificate has expired
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Shows the TLS version that was negotiated, not every version the server accepts. On Windows, a valid site can fail if its root certificate is not yet in the system store.

## Tests

```
python -m unittest
```
