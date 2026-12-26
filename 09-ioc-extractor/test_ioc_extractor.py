import unittest

from ioc_extractor import defang, extract, refang


class Tests(unittest.TestCase):
    def test_refang_then_defang(self):
        self.assertEqual(refang("hxxps://a[.]example"), "https://a.example")
        self.assertEqual(defang("https://a.example"), "hxxps://a[.]example")

    def test_url_and_host(self):
        r = extract("see hxxp://bad[.]example/x/run.php.")
        self.assertEqual(r["url"], ["http://bad.example/x/run.php"])
        self.assertEqual(r["domain"], ["bad.example"])

    def test_invalid_ip_and_version_rejected(self):
        self.assertNotIn("ipv4", extract("999.1.1.1 and 1.2.3.4.5"))
        self.assertEqual(extract("from 192.0.2.1.")["ipv4"], ["192.0.2.1"])

    def test_hash_lengths_do_not_overlap(self):
        r = extract("a" * 64)
        self.assertEqual(list(r), ["sha256"])

    def test_filenames_are_not_domains(self):
        self.assertEqual(extract("invoice.exe report.pdf"), {})

    def test_duplicates_removed(self):
        self.assertEqual(extract("CVE-2021-44228 cve-2021-44228")["cve"], ["CVE-2021-44228"])


if __name__ == "__main__":
    unittest.main()
