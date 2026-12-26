# Phishing Email Analyzer

Scores a saved `.eml` file for phishing indicators without opening anything in it.

## Features

- Checks SPF, DKIM and DMARC results and mismatched sender domains
- Finds links whose text shows a different site than their target
- Flags risky attachments, raw IP links, punycode and shorteners

## Usage

```
python phish_analyzer.py samples/suspicious.eml
```

Output:

```
LIKELY PHISHING (score 100/100): Urgent: your account is suspended
  - Reply-To domain bank-support.invalid differs from sender bank.example
  - SPF failed
  - DMARC failed
  - link points to a raw IP address: 192.0.2.44
  - link text shows bank.example but goes to 192.0.2.44
  - urgent language: suspended, urgent, verify your account, within 24 hours
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Trusts the `Authentication-Results` header, which is only reliable if your own mail server added it.

## Tests

```
python -m unittest
```
