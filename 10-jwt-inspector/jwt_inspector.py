"""Decode a JSON Web Token locally, review its claims, and optionally verify an HMAC signature."""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
import time

HMACS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
SENSITIVE = ("password", "passwd", "secret", "ssn", "credit_card", "api_key")


def b64decode(part):
    try:
        return base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_", validate=True)
    except binascii.Error as exc:
        raise ValueError("token is not valid base64url") from exc


def decode(token):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a signed JWT has exactly three parts")
    try:
        header, claims = (json.loads(b64decode(p)) for p in parts[:2])
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("header or payload is not valid JSON") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("header and payload must be JSON objects")
    return header, claims


def verify_hmac(token, key):
    """True or False for HS* tokens. Raises ValueError for any other algorithm."""
    header, _ = decode(token)
    alg = header.get("alg")
    if alg not in HMACS:
        raise ValueError(f"cannot verify algorithm {alg!r} with a shared key")
    signed, _, sig = token.strip().rpartition(".")
    return hmac.compare_digest(hmac.new(key, signed.encode(), HMACS[alg]).digest(), b64decode(sig))


def review(header, claims, now=None):
    now = time.time() if now is None else now
    out = []

    def number(name):
        value = claims.get(name)
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
            out.append(("medium", f"'{name}' is not a number"))
            return None
        return value

    if str(header.get("alg", "none")).lower() == "none":
        out.append(("critical", "alg is 'none': the token is unsigned"))
    for field in ("jku", "x5u", "jwk"):
        if field in header:
            out.append(("high", f"header has '{field}': servers must not trust keys named by the token"))
    exp, iat, nbf = number("exp"), number("iat"), number("nbf")
    if "exp" not in claims:
        out.append(("high", "no 'exp' claim: the token never expires"))
    elif exp is not None and exp < now:
        out.append(("info", "token has expired"))
    elif exp is not None and iat is not None and exp - iat > 86400:
        out.append(("medium", "lifetime is longer than 24 hours"))
    if nbf is not None and nbf > now:
        out.append(("info", "token is not valid yet"))
    for name in ("iss", "aud"):
        if name not in claims:
            out.append(("low", f"no '{name}' claim"))
    for name in claims:
        if any(s in name.lower() for s in SENSITIVE):
            out.append(("high", f"claim '{name}' looks sensitive: payloads are readable by anyone"))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, epilog="Set JWT_KEY to verify an HS256/384/512 signature.")
    p.add_argument("file", nargs="?", default="-", help="file with the token, or - for stdin (default)")
    a = p.parse_args(argv)
    try:
        if a.file == "-":
            token = sys.stdin.read()
        else:
            with open(a.file, encoding="utf-8") as fh:
                token = fh.read()
        header, claims = decode(token)
        key = os.environ.get("JWT_KEY")
        valid = verify_hmac(token, key.encode()) if key else None
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("Header: ", json.dumps(header))
    print("Payload:", json.dumps(claims))
    print("Signature:", {None: "not checked", True: "valid", False: "INVALID"}[valid])
    findings = review(header, claims)
    for severity, message in findings:
        print(f"[{severity.upper()}] {message}")
    return 1 if valid is False or any(s in ("critical", "high") for s, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
