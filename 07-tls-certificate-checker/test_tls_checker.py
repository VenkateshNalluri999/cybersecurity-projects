import argparse
import unittest
from datetime import datetime, timezone

from tls_checker import evaluate, parse_target

CERT = {"notAfter": "Jun 30 12:00:00 2026 GMT", "issuer": ((("organizationName", "Test CA"),),)}


class Tests(unittest.TestCase):
    def run_at(self, month, day, version="TLSv1.3"):
        return evaluate(CERT, version, datetime(2026, month, day, 12, tzinfo=timezone.utc))

    def test_valid(self):
        r = self.run_at(1, 1)
        self.assertEqual((r["days_left"], r["issuer"], r["problems"]), (180, "Test CA", []))

    def test_expiring(self):
        self.assertEqual(self.run_at(6, 20)["problems"], ["certificate expires in 10 day(s)"])

    def test_expired(self):
        self.assertEqual(self.run_at(7, 1)["problems"], ["certificate has expired"])

    def test_old_protocol(self):
        self.assertEqual(self.run_at(1, 1, "TLSv1.1")["problems"], ["outdated protocol TLSv1.1"])

    def test_targets(self):
        self.assertEqual(parse_target("example.com"), ("example.com", 443))
        self.assertEqual(parse_target("example.com:8443"), ("example.com", 8443))
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_target("example.com:99999")


if __name__ == "__main__":
    unittest.main()
