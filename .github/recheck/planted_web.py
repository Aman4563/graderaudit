"""Breaks one thing in the playground after the other, and runs the tests that have to notice it.

Usage: python3 planted_web.py, in web/. On a throwaway machine only.
"""

import subprocess
from pathlib import Path

MAIN, RUN = Path("src/main.ts"), Path("src/run.ts")
FAULTS = {
    "nothing": (MAIN, "", ""),
    "try again after every failure": (
        MAIN, 'error instanceof PassingError ? " Try again." : ""', '" Try again."'),
    "try again after none": (MAIN, 'error instanceof PassingError ? " Try again." : ""', '""'),
    "no try again after a time limit": (
        RUN, "time limit reached`, true, true)", "time limit reached`, true, false)"),
    "no try again if the worker doesn't load": (RUN, "|| FAILED, false, true);", "|| FAILED, false, false);"),
}
for name, (file, old, new) in FAULTS.items():
    before = file.read_text()
    assert not old or before.count(old) == 1, name
    file.write_text(before.replace(old, new) if old else before)
    built = subprocess.run(["npm", "run", "build"], capture_output=True, text=True)
    done = subprocess.run(
        ["npx", "playwright", "test", "honesty", "unstarted", "--project", "chromium"],
        capture_output=True, text=True, timeout=900,
    )
    file.write_text(before)
    failed = [each.strip()[:140] for each in done.stdout.splitlines() if each.lstrip().startswith("✘")]
    print(f"{name}: built {built.returncode == 0}, tests {'pass' if done.returncode == 0 else 'fail'} {failed[:3]}", flush=True)
