"""Static security checks for Dockerfiles."""
import argparse
import re
import sys

SECRET_NAME = re.compile(r"(?i)\b\w*(password|passwd|secret|token|api_?key)\w*(?:=|\s+)[\"']?([^\s\"']+)")


def instructions(text):
    """Yield (line number, INSTRUCTION, arguments), joining continuation lines."""
    start, buffer = 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buffer:
            start = number
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        name, _, args = (buffer + stripped).partition(" ")
        buffer = ""
        yield start, name.upper(), args.strip()


def audit(text):
    out = []
    stages = set()
    user, last_from = None, 0
    for line, name, args in instructions(text):
        def add(severity, rule, message):
            out.append({"line": line, "severity": severity, "rule": rule, "message": message})

        if name == "FROM":
            words = [w for w in args.split() if not w.startswith("--")]
            image = words[0] if words else ""
            user, last_from = None, line
            if image.lower() not in stages and image != "scratch" and "@sha256:" not in image and "$" not in image:
                tag = image.rpartition("/")[2].partition(":")[2]
                if tag in ("", "latest"):
                    add("medium", "unpinned-image", f"pin '{image}' to a version or digest")
            if len(words) >= 3 and words[1].lower() == "as":
                stages.add(words[2].lower())
        elif name == "USER":
            user = args.split(":")[0].strip()
        elif name in ("ENV", "ARG"):
            m = SECRET_NAME.search(args)
            if m and not m[2].startswith("$"):
                add("high", "secret-in-image", f"{name} stores a secret in the image history")
        elif name == "ADD" and re.search(r"https?://", args) and "--checksum=" not in args:
            add("medium", "remote-add", "ADD downloads a file without a checksum")
        elif name == "RUN":
            if re.search(r"\b(curl|wget)\b[^;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", args):
                add("high", "pipe-to-shell", "RUN pipes a download straight into a shell")
            if re.search(r"\bchmod\s+(-R\s+)?0?777\b", args):
                add("medium", "world-writable", "chmod 777 makes files writable by everyone")
            if re.search(r"\bsudo\b", args):
                add("low", "sudo", "sudo is unnecessary in a build and risky at runtime")
        elif name == "EXPOSE" and re.search(r"\b22\b", args):
            add("medium", "ssh-exposed", "containers should not run an SSH server")
    if last_from and user in (None, "root", "0"):
        out.append({"line": last_from, "severity": "high", "rule": "runs-as-root",
                    "message": "final stage runs as root: add a USER instruction"})
    return sorted(out, key=lambda f: f["line"])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dockerfile", nargs="?", default="Dockerfile")
    a = p.parse_args(argv)
    with open(a.dockerfile, encoding="utf-8") as fh:
        findings = audit(fh.read())
    for f in findings:
        print(f"line {f['line']}: [{f['severity'].upper()}] {f['rule']}: {f['message']}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
