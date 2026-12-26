import unittest

from iam_analyzer import analyze


def check(**statement):
    return analyze({"Statement": {"Effect": "Allow", **statement}})


class Tests(unittest.TestCase):
    def test_admin(self):
        self.assertEqual(check(Action="*", Resource="*")[0][0], "critical")

    def test_least_privilege_is_clean(self):
        self.assertEqual(check(Action="s3:GetObject", Resource="arn:aws:s3:::b/*"), [])

    def test_deny_is_ignored(self):
        self.assertEqual(analyze({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}), [])

    def test_escalation_through_wildcard(self):
        found = check(Action="iam:Put*", Resource="*")
        self.assertIn("iam:PutUserPolicy", found[0][2])

    def test_public_principal_and_condition(self):
        base = dict(Principal={"AWS": "*"}, Action="s3:GetObject", Resource="arn:x")
        self.assertEqual(check(**base)[0][0], "critical")
        self.assertEqual(check(**base, Condition={"Bool": {}})[0][0], "high")

    def test_not_action(self):
        self.assertIn("NotAction", check(NotAction="iam:*", Resource="*")[0][2])

    def test_invalid_document(self):
        with self.assertRaises(ValueError):
            analyze({})


if __name__ == "__main__":
    unittest.main()
