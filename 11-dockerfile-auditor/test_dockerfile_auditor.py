import unittest
from pathlib import Path

from dockerfile_auditor import audit


class Tests(unittest.TestCase):
    def rules(self, text):
        return {f["rule"] for f in audit(text)}

    def test_insecure_sample(self):
        text = (Path(__file__).parent / "samples/Dockerfile.insecure").read_text()
        self.assertEqual(self.rules(text), {"unpinned-image", "secret-in-image", "pipe-to-shell",
                                            "world-writable", "ssh-exposed", "runs-as-root"})

    def test_secure_multistage(self):
        self.assertEqual(self.rules("FROM golang:1.22 AS build\nRUN go build\nFROM build\nUSER app\n"), set())

    def test_user_in_earlier_stage_does_not_count(self):
        self.assertEqual(self.rules("FROM a:1 AS b\nUSER app\nFROM c:1\n"), {"runs-as-root"})

    def test_registry_port_is_not_a_tag(self):
        self.assertIn("unpinned-image", self.rules("FROM localhost:5000/app\nUSER app"))

    def test_continuation_lines(self):
        found = audit("FROM a:1\nUSER app\nRUN curl http://x \\\n  | sh\n")
        self.assertEqual([(f["line"], f["rule"]) for f in found], [(3, "pipe-to-shell")])


if __name__ == "__main__":
    unittest.main()
