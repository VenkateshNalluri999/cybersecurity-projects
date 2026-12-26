"""Run every project's tests, each in its own folder and process."""
import subprocess
import sys
from pathlib import Path

failed = []
projects = sorted(p for p in Path(__file__).resolve().parent.glob("[0-9][0-9]-*") if p.is_dir())
for project in projects:
    result = subprocess.run([sys.executable, "-m", "unittest"], cwd=project, capture_output=True, text=True)
    print(f"{'ok  ' if result.returncode == 0 else 'FAIL'} {project.name}")
    if result.returncode:
        failed.append(project.name)
        print(result.stderr)
print(f"{len(projects) - len(failed)}/{len(projects)} projects passed")
sys.exit(bool(failed) or not projects)
