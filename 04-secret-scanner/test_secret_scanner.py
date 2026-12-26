import tempfile
import unittest
from pathlib import Path

from secret_scanner import scan_path, scan_text

# Assembled at runtime so that this file never contains a credential-shaped string.
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GITHUB = "ghp_" + "a1B2" * 9


class Tests(unittest.TestCase):
    def rules(self, text):
        return [f["rule"] for f in scan_text(text)]

    def test_known_formats(self):
        self.assertEqual(self.rules(f"key = {AWS}"), ["aws-access-key"])
        self.assertEqual(self.rules(f'token = "{GITHUB}"'), ["github-token"])
        self.assertEqual(self.rules("-----BEGIN RSA " + "PRIVATE KEY-----"), ["private-key"])

    def test_generic_needs_entropy(self):
        self.assertEqual(self.rules('db_password = "' + "x7Kp2mQ9vL4t" + 'Zr8w"'), ["high-entropy-assignment"])
        self.assertEqual(self.rules('password = "aaaaaaaaaaaaaaaa"'), [])

    def test_output_is_redacted(self):
        self.assertNotIn(AWS, str(scan_text(AWS)))

    def test_ignore_comment(self):
        self.assertEqual(self.rules(f"{AWS}  # secret-scanner:ignore"), [])

    def test_skips_binary_and_vendor_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "node_modules").mkdir()
            (root / "node_modules/x.js").write_text(AWS)
            (root / "blob.bin").write_bytes(b"\0" + AWS.encode())
            (root / "app.py").write_text(f"\nk='{AWS}'")
            found = scan_path(root)
        self.assertEqual([(Path(f["file"]).name, f["line"]) for f in found], [("app.py", 2)])


if __name__ == "__main__":
    unittest.main()
