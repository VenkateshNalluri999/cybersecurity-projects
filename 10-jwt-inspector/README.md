# JWT Inspector

Decodes a JSON Web Token locally and reviews it for security mistakes.

## Features

- Flags `alg: none`, missing expiry, long lifetimes and sensitive claims
- Verifies HS256, HS384 and HS512 signatures with `JWT_KEY`
- Reads tokens from a file or stdin, keeping them out of shell history

## Usage

```
python jwt_inspector.py token.txt
```

Exit codes: 0 means clean, 1 means findings, 2 means an error.

## Limitations

Does not verify RSA or ECDSA signatures.

## Tests

```
python -m unittest
```
