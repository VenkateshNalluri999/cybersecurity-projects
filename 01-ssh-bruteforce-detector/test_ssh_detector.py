import unittest
from datetime import datetime, timedelta
from pathlib import Path

from ssh_detector import detect, parse

T0 = datetime(2026, 1, 1)


def fails(n, gap_seconds=1, users=("root",)):
    return [(T0 + timedelta(seconds=i * gap_seconds), False, users[i % len(users)], "203.0.113.1") for i in range(n)]


class Tests(unittest.TestCase):
    def test_sample(self):
        with open(Path(__file__).parent / "samples/auth.log", encoding="utf-8") as fh:
            result = detect(parse(fh, 2026))
        self.assertEqual([f["type"] for f in result], ["possible_compromise", "password_spray"])

    def test_below_threshold(self):
        self.assertEqual(detect(fails(4)), [])

    def test_slow_failures_fall_outside_window(self):
        self.assertEqual(detect(fails(10, gap_seconds=300)), [])

    def test_brute_force(self):
        self.assertEqual(detect(fails(5))[0]["type"], "brute_force")

    def test_success_after_window_is_not_compromise(self):
        events = fails(5) + [(T0 + timedelta(hours=2), True, "root", "203.0.113.1")]
        self.assertEqual(detect(events)[0]["type"], "brute_force")

    def test_ignores_unrelated_lines(self):
        self.assertEqual(list(parse(["Mar 10 08:00:00 h cron[1]: job"], 2026)), [])


if __name__ == "__main__":
    unittest.main()
