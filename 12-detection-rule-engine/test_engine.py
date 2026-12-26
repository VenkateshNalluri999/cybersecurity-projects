import unittest
from pathlib import Path

from engine import block_matches, load_rules, read_events, run, validate

HERE = Path(__file__).parent


class Tests(unittest.TestCase):
    def test_sample(self):
        with open(HERE / "samples/events.jsonl", encoding="utf-8") as fh:
            alerts = list(run(load_rules(HERE / "rules"), read_events(fh)))
        self.assertEqual([(a["line"], a["id"]) for a in alerts], [(2, "proc-001"), (2, "proc-002"), (4, "evt-001")])

    def test_operators(self):
        event = {"a": {"b": "Hello World"}}
        for block in ({"a.b|contains": "LO W"}, {"a.b|startswith": "hello"}, {"a.b|endswith": "world"}, {"a.b": ["x", "hello world"]}):
            self.assertTrue(block_matches(event, block), block)

    def test_all_fields_required(self):
        self.assertFalse(block_matches({"a": 1}, {"a": 1, "b": 2}))
        self.assertFalse(block_matches({"a": "text"}, {"a.b": 1}))

    def test_invalid_rules(self):
        base = {"id": "x", "title": "t", "level": "high", "match": {"a": 1}}
        for change in ({"level": "bad"}, {"match": {}}, {"match": {"a|nope": 1}}):
            with self.subTest(change), self.assertRaises(ValueError):
                validate(base | change)


if __name__ == "__main__":
    unittest.main()
