import unittest
from pathlib import Path

from web_log_analyzer import analyze


def line(path, status=200, agent="Mozilla/5.0"):
    return f'192.0.2.1 - - [10/Mar/2026:10:00:00 +0000] "GET {path} HTTP/1.1" {status} 10 "-" "{agent}"'


class Tests(unittest.TestCase):
    def kinds(self, *a, **kw):
        return [h["type"] for h in analyze([line(*a, **kw)])["hits"]]

    def test_sample(self):
        with open(Path(__file__).parent / "samples/access.log", encoding="utf-8") as fh:
            r = analyze(fh)
        self.assertEqual(set(r["by_ip"]), {"203.0.113.9", "198.51.100.4"})

    def test_signatures(self):
        self.assertEqual(self.kinds("/?q=1+UNION+ALL+SELECT+x"), ["sql-injection"])
        self.assertEqual(self.kinds("/?q=%3Cscript%3E"), ["cross-site-scripting"])
        self.assertEqual(self.kinds("/?q=%253Cscript%253E"), ["cross-site-scripting"])
        self.assertEqual(self.kinds("/", agent="${jndi:ldap://x}"), ["log4shell"])

    def test_normal_requests_are_clean(self):
        for path in ("/", "/credit-union/select-plan", "/search?q=cats+or+dogs", "/a/../b", "/environment"):
            self.assertEqual(self.kinds(path), [], path)

    def test_content_discovery(self):
        r = analyze([line(f"/{i}", 404) for i in range(20)])
        self.assertEqual(r["by_ip"], {"192.0.2.1": {"content-discovery": 20}})

    def test_unparsed_lines_are_counted(self):
        self.assertEqual(analyze(["garbage", ""])["unparsed_lines"], 1)


if __name__ == "__main__":
    unittest.main()
