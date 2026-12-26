# Password Auditor

Rates passwords offline, with an optional Have I Been Pwned lookup.

## Features

- Catches common passwords, including leetspeak spellings
- Detects keyboard sequences and repeated characters
- Breach lookup uses k-anonymity: only 5 characters of the SHA-1 hash are sent

## Usage

```
python password_auditor.py --file samples/passwords.txt
```

Output:

```
#1: WEAK (score 30) contains a common password
#2: WEAK (score 0) shorter than 12 characters; contains a common password; contains a keyboard or alphabet sequence
#3: STRONG (score 100) no issues
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

The score is a heuristic and the built-in word list is short. Use `--breach-check` for real coverage.

## Tests

```
python -m unittest
```
