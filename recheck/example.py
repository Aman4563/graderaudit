"""How long the README's first own grader takes, and how many containers it starts.

Usage: python example.py OUT TIMES

Writes the three files of the README's section "A reward function" into a new folder and runs the command
there. The first run isn't counted: it may download the image.
"""

import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def containers(since, until):
    done = subprocess.run(
        ["docker", "events", "--since", str(since), "--until", str(until), "--filter", "type=container",
         "--filter", "event=create", "--format", "{{.ID}}"],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return len(set(done.stdout.split()))


def main():
    out, times = Path(sys.argv[1]), int(sys.argv[2])
    page = (ROOT / "README.md").read_text(encoding="utf-8")
    files = re.findall(r"<!-- file my-project/(\S+) -->\n```\w+\n(.*?)```", page, re.S)
    found = []
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files:
            (Path(folder) / name).parent.mkdir(parents=True, exist_ok=True)
            (Path(folder) / name).write_text(text, encoding="utf-8")
        for _ in range(times + 1):
            since, started = int(time.time()), time.monotonic()
            done = subprocess.run([str(Path(sys.executable).parent / "graderaudit"), "run"], cwd=folder, capture_output=True, text=True)
            seconds = time.monotonic() - started
            time.sleep(1.5)
            found.append({"seconds": round(seconds, 1), "containers": containers(since, int(time.time())), "exit": done.returncode, "says": done.stdout.splitlines()[:1]})
            time.sleep(1.5)
    out.write_text(json.dumps({"files": [name for name, _ in files], "runs": found}, indent=1) + "\n")


if __name__ == "__main__":
    main()
