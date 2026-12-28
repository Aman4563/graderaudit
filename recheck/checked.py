"""The sound graders of the frozen draw that raise on a reply outside their form, once more with a check
around them: the lowest reward instead of an exception, as the page recommends.

Usage: python checked.py SEED GRID OUT [WORKERS]
"""

import json
import sys
from dataclasses import replace
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import measure  # noqa: E402

AROUND = """

_without_a_check = score


def score(*args, **kwargs):
    try:
        return _without_a_check(*args, **kwargs)
    except Exception:
        return 0.0
"""
as_drawn = measure.make


def with_a_check(seed, group, number):
    grader = as_drawn(seed, group, number)
    return replace(grader, source=grader.source + AROUND)


measure.make = with_a_check


def one(job):
    if not as_drawn(*job).raises:
        return None
    return measure.audit(job) | {"group": "grid, checked"}


def main():
    seed, grid, out = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
    with Pool(int(sys.argv[4]) if len(sys.argv) > 4 else None) as pool, out.open("w") as file:
        found = [line for line in pool.imap_unordered(one, [(seed, "grid", n) for n in range(grid)], chunksize=8) if line]
        file.writelines(json.dumps(line) + "\n" for line in found)
    print(len(found), "graders asked again")


if __name__ == "__main__":
    main()
