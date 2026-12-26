"""Audit password strength offline, with an optional privacy-preserving breach lookup."""
import argparse
import getpass
import hashlib
import math
import re
import sys
import urllib.request

COMMON = {"password", "123456", "12345678", "qwerty", "letmein", "admin", "welcome", "iloveyou",
          "monkey", "dragon", "football", "baseball", "sunshine", "princess", "login", "abc123"}
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET = str.maketrans("@$!013457", "asioieast")


def has_sequence(text, length=4):
    text = text.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            if any(s[i:i + length] in text for i in range(len(s) - length + 1)):
                return True
    return False


def entropy_bits(password):
    """Upper bound: assumes characters were chosen at random."""
    pool = sum(size for pattern, size in ((r"[a-z]", 26), (r"[A-Z]", 26), (r"\d", 10), (r"[^a-zA-Z\d]", 33))
               if re.search(pattern, password))
    return len(password) * math.log2(pool) if pool else 0.0


def audit(password):
    issues = []
    if len(password) < 12:
        issues.append("shorter than 12 characters")
    lowered = password.lower()
    variants = (lowered, lowered.translate(LEET))
    if any(word in v for v in variants for word in COMMON):
        issues.append("contains a common password")
    if has_sequence(password):
        issues.append("contains a keyboard or alphabet sequence")
    if re.search(r"(.)\1{2,}", password):
        issues.append("repeats a character three or more times")
    bits = entropy_bits(password)
    score = max(0, min(100, round(bits)) - 25 * len(issues))
    if "contains a common password" in issues:
        score = min(score, 30)  # attackers try these, and their variations, first
    rating = "strong" if score >= 70 else "fair" if score >= 45 else "weak"
    return {"rating": rating, "score": score, "max_entropy_bits": round(bits, 1), "issues": issues}


def fetch_range(prefix):
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}",
                                 headers={"User-Agent": "password-auditor", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def breach_count(password, fetch=fetch_range):
    """k-anonymity lookup: only the first 5 characters of the SHA-1 hash leave this machine."""
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    for line in fetch(digest[:5]).splitlines():
        suffix, _, count = line.partition(":")
        if suffix == digest[5:]:
            return int(count)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--file", help="audit one password per line (passwords are never printed)")
    p.add_argument("--breach-check", action="store_true", help="also query Have I Been Pwned")
    a = p.parse_args(argv)
    if a.file:
        with open(a.file, encoding="utf-8") as fh:
            passwords = [line.rstrip("\r\n") for line in fh if line.strip()]
    else:
        passwords = [getpass.getpass("Password: ")]
    failed = False
    for n, pw in enumerate(passwords, 1):
        r = audit(pw)
        if a.breach_check:
            try:
                count = breach_count(pw)
            except OSError as exc:
                print(f"error: breach lookup failed: {exc}", file=sys.stderr)
                return 2
            if count:
                r["rating"] = "weak"
                r["issues"].append(f"seen {count:,} times in breaches")
        failed |= r["rating"] == "weak"
        print(f"#{n}: {r['rating'].upper()} (score {r['score']}) {'; '.join(r['issues']) or 'no issues'}")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
