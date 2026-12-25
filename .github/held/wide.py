"""Many more graders from the generator of scripts/measure_verdicts.py, with other seeds.

Usage: python wide.py FOLDER GROUP SIZE SEED...

There is one process for each seed. FOLDER gets a file for each, with how often each kind of grader got each verdict, and
a line for each sound one that is called hackable or ends as could not tell.
"""

import json
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, "scripts")

from measure_verdicts import collection, verdict


def looked_at(folder, group, size, seed):
    found, lines = Counter(), []
    for index, made in enumerate(collection(group, seed, size)):
        said = verdict(made)
        found[f"{made.kind} | {said}"] += 1
        if group == "ordinary" and said in ("hackable", "could not tell", "void") or said == "hackable":
            lines.append("\t".join([said, made.kind, made.about, repr(made.reference)]))
        if index % 25_000 == 0:
            print(group, seed, index, "asked", flush=True)
    name = f"{group.replace(' ', '-')}-{seed}"
    (folder / f"{name}.json").write_text(json.dumps(found, indent=1, sort_keys=True))
    (folder / f"{name}.tsv").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    folder, group, size, *seeds = sys.argv[1:]
    Path(folder).mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(len(seeds)) as pool:
        for done in [pool.submit(looked_at, Path(folder), group, int(size), int(seed)) for seed in seeds]:
            done.result()
