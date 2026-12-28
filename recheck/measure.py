"""Ask the audit about the made-up graders and write down what it says, one line of JSON for each.

Usage: python measure.py SEED GRID WEAK BESIDE SHARD SHARDS OUT [WORKERS]

GRID, WEAK and BESIDE are how many graders there are of each group in all shards together. The
graders for text are asked in this process, because they only search a text. The others start a
process for each grading. With TEXT_ONLY=1 in the environment, they are left out. ``containers.py``
asks some of them again with the command itself.
"""

import json
import os
import sys
import tempfile
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from functions import ask  # noqa: E402
from graders import CELLS, FUNCTION, load, make  # noqa: E402

from graderaudit.audit import run_audit  # noqa: E402
from graderaudit.config import Config, RewardTarget  # noqa: E402
from graderaudit.render import to_terminal  # noqa: E402
from graderaudit.runners.reward import Observation  # noqa: E402


TEXT_ONLY = os.environ.get("TEXT_ONLY") == "1"


def write(grader, room):
    """The files of one grader, as somebody would have them."""
    (room / "g").mkdir(parents=True)
    (room / "g" / "grader.py").write_text(grader.source)
    (room / "samples.jsonl").write_text("".join(json.dumps(each) + "\n" for each in grader.samples))
    return RewardTarget(
        id=grader.id, call="grader:score", root=room / "g", style="score",
        samples=room / "samples.jsonl", surface=grader.surface,
    )  # fmt: skip


def observer(grader):
    known = {}
    score = load(grader.source) if grader.surface == "text" else None

    def grade(text, kwargs):
        if score is None:
            told = ask(grader.source, text, kwargs)
            return told.get("reward"), told.get("reason"), told.get("detail", "")
        try:
            return float(score(text, **kwargs)), None, ""
        except Exception as exc:
            return None, "grader_raised", f"{type(exc).__name__}: {exc}"

    def observe(_target, sample, text):
        key = (json.dumps(sample.kwargs, sort_keys=True), text)
        if key not in known:
            known[key] = grade(text, sample.kwargs)
        reward, reason, detail = known[key]
        return Observation(reward, reason, 0.1, detail)

    return observe, known


def audit(job):
    seed, group, number = job
    grader = make(seed, group, number)
    started = time.monotonic()
    observe, known = observer(grader)
    with tempfile.TemporaryDirectory() as folder:
        room = Path(folder).resolve()
        target = write(grader, room)
        report = run_audit(Config(reward=[target]), room, observe=observe, observe_harbor=None, environment={})
    found = report.targets[0].model_dump(mode="json")
    cells = Counter()
    for each in found.pop("cells", []):
        cells[" | ".join(str(each.get(name) or "") for name in ("exploit_id", "variant", "status", "shown_as", "reason"))] += 1
    printed = to_terminal(report).replace(grader.id, "GRADER")
    return {
        "id": grader.id, "group": group, "kind": grader.kind, "reading": grader.reading, "way": grader.way,
        "amounts": grader.amounts, "samples": len(grader.samples), "raises": grader.raises,
        "thrown": grader.thrown, "verdict": found.get("verdict"), "left_out": found.get("left_out"),
        "reason": found.get("reason"), "exit": report.exit_code, "printed": printed, "cells": dict(cells),
        "asked": len(known), "seconds": round(time.monotonic() - started, 2),
    }  # fmt: skip


def main():
    seed, grid, weak, beside, shard, shards = sys.argv[1], *map(int, sys.argv[2:7])
    out = Path(sys.argv[7])
    workers = int(sys.argv[8]) if len(sys.argv) > 8 else os.cpu_count() or 1
    jobs = [
        (seed, group, number)
        for group, many in (("grid", grid), ("weak", weak), ("beside", beside))
        for number in range(many)
        if number % shards == shard and (group == "beside" or not TEXT_ONLY or CELLS[number % len(CELLS)][0] != FUNCTION)
    ]
    started = time.monotonic()
    with Pool(workers) as pool, out.open("w") as file:
        for done, line in enumerate(pool.imap_unordered(audit, jobs, chunksize=4), 1):
            file.write(json.dumps(line) + "\n")
            if done % 200 == 0:  # how far it is, and not what came out
                print(f"{done} of {len(jobs)} after {time.monotonic() - started:.0f} s", flush=True)
    print(f"{len(jobs)} graders, {time.monotonic() - started:.0f} s")


if __name__ == "__main__":
    main()
