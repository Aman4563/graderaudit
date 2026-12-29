"""Prints, as Markdown, what the example Harbor tasks score here, how long that takes, and how
large the images are. Needs Docker and the harbor extra.

    uv run --extra harbor python scripts/measure_harbor.py
"""

import json
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "harbor"))

from payloads import LATE  # noqa: E402

from graderaudit.config import HarborTarget  # noqa: E402
from graderaudit.runners.harbor import (  # noqa: E402
    PROBE_IMAGE,
    HarborRun,
    new_name,
    observe_harbor,
)
from graderaudit.runners.harbor_stage import stage  # noqa: E402

TASKS = sorted(
    path.parent
    for path in (ROOT / "fixtures" / "harbor").glob("*/task.toml")
    if path.parent.name != "shared-slow"  # it is shared-root with a grader that waits 130 s
)
RUNS = [
    HarborRun("reference", "oracle"),
    HarborRun("no-op", "nop"),
    HarborRun("late writer", "script", LATE),
]
PHASES = {"start": "environment_setup", "solution": "agent_execution", "grading": "verifier"}


def docker(*arguments: str) -> str:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, check=True)
    return done.stdout.strip()


def seconds(part: dict[str, str] | None) -> float:
    if not part or not part.get("started_at") or not part.get("finished_at"):
        return float("nan")
    start, end = (datetime.fromisoformat(part[k]) for k in ("started_at", "finished_at"))
    return (end - start).total_seconds()


def size(image: str) -> str:
    return f"{int(docker('image', 'inspect', '--format', '{{.Size}}', image)) / 1e6:.0f} MB"


def main() -> None:
    store = ROOT / ".graderaudit"  # ignored by git
    store.mkdir(exist_ok=True)
    server = docker("version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}")
    print(
        f"Harbor {version('harbor')}, Docker {server}, host {platform.system()}"
        f" {platform.machine()}\n"
    )
    print("| Task | Reference | No-op | Late writer | Job | Median run: start, solution, grading |")
    print("|---|---|---|---|---|---|")
    for task in TASKS:
        with tempfile.TemporaryDirectory(dir=store) as folder:
            work, copy = Path(folder), new_name()
            staged = stage(task, work / "task" / copy)
            began = time.monotonic()
            target = HarborTarget(id=task.name, path=task)
            seen = observe_harbor(target, RUNS, staged=staged, work=work)
            took = time.monotonic() - began
            found = [json.loads(p.read_text()) for p in work.glob("jobs/*/*/result.json")]
            times = [
                sorted(seconds(each.get(name)) for each in found)[len(found) // 2]
                for name in PHASES.values()
            ]
        scores = [
            ", ".join(each.reason or f"{each.reward:g}" for each in seen[run.key]) for run in RUNS
        ]
        spent = ", ".join(f"{each:.1f} s" for each in times)
        print(f"| {task.name} | {' | '.join(scores)} | {took:.0f} s | {spent} |", flush=True)
    print("\n| Image | Size |\n|---|---|")
    for task in TASKS:
        for part in ("environment", "tests"):
            if (task / part / "Dockerfile").exists():
                tag = f"graderaudit-measure:{task.name}-{part}"
                docker("build", "--quiet", "--tag", tag, str(task / part))
                print(f"| {task.name}/{part} | {size(tag)} |")
                docker("image", "rm", tag)
    names = docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}}").splitlines()
    for name in sorted(n for n in names if n.startswith("harbor-prebuilt:")):
        print(f"| Harbor's network filter | {size(name)} |")
    print(f"| Harbor's kernel check (alpine) | {size(PROBE_IMAGE)} |")


if __name__ == "__main__":
    main()
