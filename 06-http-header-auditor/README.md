# HTTP Security Header Auditor

Grades a site's security headers and cookie flags from A to F.

## Features

- Reviews CSP, HSTS, clickjacking, MIME sniffing and referrer policy
- Checks every cookie for Secure, HttpOnly and SameSite
- Works on a live URL or a saved header file

## Usage

```
python header_auditor.py --file samples/headers.txt
```

Output:

```
Grade: D
  [MEDIUM] HSTS max-age is under 180 days
  [MEDIUM] CSP allows 'unsafe-inline' scripts
  [MEDIUM] X-Content-Type-Options is not 'nosniff'
  [LOW] Referrer-Policy is missing
  [LOW] server software details are disclosed
  [MEDIUM] cookie 'session' lacks Secure, SameSite
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Checks one response. The grading scale is this project's own, not an industry standard.

## Tests

```
python -m unittest
```
