"""File integrity monitor: baseline a directory, then report added, removed and modified files."""
import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path


def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot(root, exclude=()):
    root = Path(root).resolve()
    skip = {Path(e).resolve() for e in exclude}
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.resolve() in skip:
            continue
        try:
            result[path.relative_to(root).as_posix()] = hash_file(path)
        except OSError as exc:
            result[path.relative_to(root).as_posix()] = f"unreadable: {type(exc).__name__}"
    return result


def signature(files, key):
    return hmac.new(key, json.dumps(files, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def save(files, path, key=None):
    data = {"files": files}
    if key:
        data["hmac"] = signature(files, key)
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def load(path, key=None):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if key and not hmac.compare_digest(data.get("hmac", ""), signature(data["files"], key)):
        raise ValueError("baseline signature does not match: it was altered or signed with another key")
    if not key and "hmac" in data:
        raise ValueError("baseline is signed: set FIM_KEY to verify it")
    return data["files"]


def compare(old, new):
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "modified": sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, epilog="Set FIM_KEY to sign the baseline with HMAC-SHA256.")
    p.add_argument("command", choices=["baseline", "check"])
    p.add_argument("directory")
    p.add_argument("--db", default="baseline.json")
    a = p.parse_args(argv)
    if not Path(a.directory).is_dir():
        p.error("directory does not exist")
    key = os.environ.get("FIM_KEY", "").encode() or None
    files = snapshot(a.directory, exclude=[a.db])
    if a.command == "baseline":
        save(files, a.db, key)
        print(f"Baseline saved: {len(files)} file(s)")
        return 0
    try:
        changes = compare(load(a.db, key), files)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for kind, names in changes.items():
        for name in names:
            print(f"{kind.upper():9} {name}")
    total = sum(map(len, changes.values()))
    print(f"{total} change(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
