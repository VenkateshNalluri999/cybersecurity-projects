import hashlib
import unittest

from password_auditor import audit, breach_count, entropy_bits


class Tests(unittest.TestCase):
    def test_leetspeak_common_password(self):
        r = audit("P@ssw0rd2024!")
        self.assertIn("contains a common password", r["issues"])
        self.assertEqual(r["rating"], "weak")

    def test_strong_passphrase(self):
        r = audit("velvet-Orbit7-canyon-Lamp")
        self.assertEqual((r["rating"], r["issues"]), ("strong", []))

    def test_reverse_sequence_and_repeats(self):
        issues = audit("xx9876yyyzz")["issues"]
        self.assertIn("contains a keyboard or alphabet sequence", issues)
        self.assertIn("repeats a character three or more times", issues)

    def test_empty(self):
        self.assertEqual(entropy_bits(""), 0)
        self.assertEqual(audit("")["rating"], "weak")

    def test_breach_lookup_sends_only_prefix(self):
        digest = hashlib.sha1(b"secret").hexdigest().upper()
        sent = []

        def fake(prefix):
            sent.append(prefix)
            return f"{'0' * 35}:3\r\n{digest[5:]}:42"

        self.assertEqual(breach_count("secret", fake), 42)
        self.assertEqual(sent, [digest[:5]])


if __name__ == "__main__":
    unittest.main()
