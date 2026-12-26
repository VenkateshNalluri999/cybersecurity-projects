import base64
import hashlib
import hmac
import json
import unittest

from jwt_inspector import decode, review, verify_hmac


def make(header, claims, key=b"demo"):
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    body = f"{enc(json.dumps(header).encode())}.{enc(json.dumps(claims).encode())}"
    return f"{body}.{enc(hmac.new(key, body.encode(), hashlib.sha256).digest())}"


class Tests(unittest.TestCase):
    good = {"iss": "x", "aud": "y", "iat": 1000, "exp": 4600}

    def test_signature(self):
        token = make({"alg": "HS256"}, self.good)
        self.assertEqual(decode(token)[1], self.good)
        self.assertTrue(verify_hmac(token, b"demo"))
        self.assertFalse(verify_hmac(token, b"wrong"))

    def test_none_algorithm(self):
        self.assertEqual(review({"alg": "None"}, self.good, 2000)[0][0], "critical")
        with self.assertRaises(ValueError):
            verify_hmac(make({"alg": "none"}, {}), b"demo")

    def test_clean_token(self):
        self.assertEqual(review({"alg": "HS256"}, self.good, 2000), [])

    def test_claim_problems(self):
        text = str(review({"alg": "HS256", "jku": "u"}, {"user_password": "x"}, 0))
        for expected in ("jku", "never expires", "user_password", "'aud'"):
            self.assertIn(expected, text)

    def test_expired_and_malformed_exp(self):
        self.assertIn(("info", "token has expired"), review({"alg": "HS256"}, self.good, 9999))
        self.assertIn(("medium", "'exp' is not a number"), review({"alg": "HS256"}, {"exp": "soon"}, 0))

    def test_malformed(self):
        for token in ("a.b", "!!.!!.!!", "", "bnVsbA.bnVsbA.x"):
            with self.subTest(token), self.assertRaises(ValueError):
                decode(token)


if __name__ == "__main__":
    unittest.main()
