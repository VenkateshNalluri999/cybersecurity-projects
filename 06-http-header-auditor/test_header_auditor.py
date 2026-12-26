import unittest

from header_auditor import audit, grade

GOOD = [("Strict-Transport-Security", "max-age=31536000"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
        ("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Lax")]


class Tests(unittest.TestCase):
    def text(self, headers, **kw):
        return " | ".join(m for _, m in audit(headers, **kw))

    def test_good_site_gets_a(self):
        self.assertEqual(audit(GOOD), [])
        self.assertEqual(grade([]), "A")

    def test_empty_gets_f(self):
        self.assertEqual(grade(audit([])), "F")

    def test_every_cookie_is_checked(self):
        self.assertIn("cookie 'b' lacks Secure, SameSite", self.text(GOOD + [("set-cookie", "b=2; HttpOnly")]))

    def test_nonce_neutralises_unsafe_inline(self):
        csp = [("Content-Security-Policy", "script-src 'nonce-abc' 'unsafe-inline'")]
        self.assertNotIn("unsafe-inline", self.text(csp))

    def test_plain_http(self):
        self.assertIn("plain HTTP", self.text(GOOD, https=False))


if __name__ == "__main__":
    unittest.main()
