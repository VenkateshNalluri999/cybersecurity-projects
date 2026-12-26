import unittest
from email.message import EmailMessage
from pathlib import Path

from phish_analyzer import analyze


def message(body="Hello", subtype="plain", **headers):
    m = EmailMessage()
    m["From"], m["Subject"] = "a@example.com", "Lunch"
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(body, subtype=subtype)
    return m


class Tests(unittest.TestCase):
    def test_sample_is_phishing(self):
        r = analyze((Path(__file__).parent / "samples/suspicious.eml").read_bytes())
        self.assertEqual(r["verdict"], "likely phishing")
        self.assertIn("link text shows bank.example but goes to 192.0.2.44", r["indicators"])

    def test_clean(self):
        r = analyze(message("See https://example.com/menu").as_bytes())
        self.assertEqual((r["score"], r["indicators"]), (0, []))

    def test_matching_link_text(self):
        r = analyze(message('<a href="https://www.example.com/a">https://example.com</a>', "html").as_bytes())
        self.assertEqual(r["score"], 0)

    def test_attachment(self):
        m = message()
        m.add_attachment(b"x", maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
        self.assertEqual(analyze(m.as_bytes())["indicators"], ["risky attachment: invoice.pdf.exe"])

    def test_malformed_url_does_not_crash(self):
        analyze(message('<a href="http://[bad">x</a>', "html").as_bytes())


if __name__ == "__main__":
    unittest.main()
