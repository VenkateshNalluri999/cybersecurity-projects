import json
import tempfile
import unittest
from pathlib import Path

from fim import compare, load, save, snapshot


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "a.txt").write_text("a")
        (self.dir / "b.txt").write_text("b")

    def test_detects_all_change_types(self):
        old = snapshot(self.dir)
        (self.dir / "a.txt").write_text("changed")
        (self.dir / "b.txt").unlink()
        (self.dir / "sub").mkdir()
        (self.dir / "sub/c.txt").write_text("c")
        self.assertEqual(compare(old, snapshot(self.dir)),
                         {"added": ["sub/c.txt"], "removed": ["b.txt"], "modified": ["a.txt"]})

    def test_baseline_file_is_excluded(self):
        db = self.dir / "baseline.json"
        save(snapshot(self.dir), db)
        self.assertNotIn("baseline.json", snapshot(self.dir, exclude=[db]))

    def test_tampered_baseline_is_rejected(self):
        db = self.dir / "db.json"
        save({"a": "1"}, db, b"key")
        self.assertEqual(load(db, b"key"), {"a": "1"})
        data = json.loads(db.read_text())
        data["files"]["a"] = "2"
        db.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load(db, b"key")

    def test_signed_baseline_needs_key(self):
        db = self.dir / "db.json"
        save({}, db, b"key")
        with self.assertRaises(ValueError):
            load(db)


if __name__ == "__main__":
    unittest.main()
