import socket
import unittest

from port_auditor import parse_ports, resolve_private, scan


class Tests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("80,20-22,80"), [20, 21, 22, 80])
        self.assertEqual(parse_ports(""), [])

    def test_bad_ports(self):
        for text in ("0", "70000", "90-80", "abc"):
            with self.subTest(text), self.assertRaises(ValueError):
                parse_ports(text)

    def test_public_address_is_refused(self):
        with self.assertRaises(ValueError):
            resolve_private("8.8.8.8")
        self.assertEqual(resolve_private("127.0.0.1"), "127.0.0.1")

    def test_finds_listener(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            self.assertEqual(scan("127.0.0.1", [port]), [port])
        self.assertEqual(scan("127.0.0.1", [port]), [])


if __name__ == "__main__":
    unittest.main()
