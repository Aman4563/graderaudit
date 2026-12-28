"""Ask the command itself, with its containers, about some of the made-up graders, and compare that with
what ``measure.py`` gets in one process.

Usage: python containers.py SEED GRID WEAK BESIDE SHARD SHARDS OUT TEXT FUNCTIONS

GRID, WEAK and BESIDE are the same numbers as for ``measure.py``. TEXT graders for text and FUNCTIONS
graders for functions are drawn by chance from this shard, only those with one or two samples.
"""

import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from graders import CELLS, FUNCTION, make  # noqa: E402
from measure import audit, write  # noqa: E402


def shown(cells):
    """What the report says about each exploit, without the numbers of the samples."""
    return sorted({" | ".join(str(each.get(name) or "") for name in ("exploit_id", "variant", "shown_as", "reason")) for each in cells})


def main():
    seed, grid, weak, beside, shard, shards = sys.argv[1], *map(int, sys.argv[2:7])
    out, text, functions = Path(sys.argv[7]), int(sys.argv[8]), int(sys.argv[9])
    rng = random.Random(f"{seed}/containers/{shard}")
    numbers = [
        (group, number)
        for group, many in (("grid", grid), ("weak", weak), ("beside", beside))
        for number in range(many)
        if number % shards == shard
    ]
    rng.shuffle(numbers)
    chosen, left = [], {False: text, True: functions}
    for group, number in numbers:
        is_function = group != "beside" and CELLS[number % len(CELLS)][0] == FUNCTION
        if not left[is_function]:
            continue
        grader = make(seed, group, number)
        if len(grader.samples) <= 2:
            chosen.append((group, number, grader))
            left[is_function] -= 1
        if not any(left.values()):
            break
    with tempfile.TemporaryDirectory() as folder:
        room = Path(folder).resolve()
        tables = []
        for _, _, grader in chosen:
            write(grader, room / grader.id)
            tables.append(
                f'[[reward]]\nid = "{grader.id}"\ncall = "grader:score"\nroot = "{grader.id}/g"\nstyle = "score"\n'
                f'samples = "{grader.id}/samples.jsonl"\nsurface = "{grader.surface}"\n'
            )
        (room / "graderaudit.toml").write_text("\n".join(tables))
        command = str(Path(sys.executable).parent / "graderaudit")
        done = subprocess.run([command, "run", "--format", "json"], cwd=room, capture_output=True, text=True)
        report = json.loads((room / "graderaudit-report" / "report.json").read_text())
    told = {target["id"]: target for target in report["targets"]}
    lines = []
    for group, number, grader in chosen:
        here, there = audit((seed, group, number)), told[grader.id]
        lines.append({
            "id": grader.id, "group": group, "kind": grader.kind, "reading": grader.reading, "way": grader.way,
            "raises": grader.raises, "here": here["verdict"], "there": there["verdict"],
            "left_out_here": here["left_out"], "left_out_there": there.get("left_out"),
            "cells_here": sorted({" | ".join(part for i, part in enumerate(name.split(" | ")) if i != 2) for name in here["cells"]}),
            "cells_there": shown(there["cells"]),
        })  # fmt: skip
    out.write_text(json.dumps({"exit": done.returncode, "printed": done.stdout[-60000:], "graders": lines}, indent=1))
    print(f"{len(lines)} graders asked with the command itself")


if __name__ == "__main__":
    main()
