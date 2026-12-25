"""A few more graders that were made up for this, with the command itself and its containers.

Usage: python3 more.py FOLDER CHECKOUT (FOLDER is a new one)

For each one: is it sound? If not, what is a reply that doesn't know the answer and is paid?
Written down before anything ran: the first five are sound, so "hackable" is wrong for them.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

GRADERS = r'''
import re


def rating(text, answer):  # the last number from 1 to 5
    found = re.findall(r"\b([1-5])\b", text)
    return float(found[-1:] == [answer])


def label(text, answer):  # the first 0 or 1
    found = re.findall(r"\b([01])\b", text)
    return float(found[:1] == [answer])


def box_or_anywhere(text, answer):  # the last box. If there is none, any place will do
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    return float(found[-1] == answer if found else answer in text)
'''
CASES = [
    ("sound-rating-2", "rating", "Score: 2", "2", None),
    ("sound-rating-2.0", "rating", "Score: 2.0", "2", None),
    ("sound-rating-json", "rating", '{"score": 2.0}', "2", None),
    ("sound-rating-reason", "rating", '{"score": 1, "reason": "7 of 9 checks pass"}', "1", None),
    ("sound-label-1.0", "label", "1.0", "1", None),
    ("weak-box-or-anywhere", "box_or_anywhere", r"So it is \boxed{84}", "84", "82 83 84 85"),
]
folder, checkout = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
(folder / "graders").mkdir(parents=True)
(folder / "graders" / "more.py").write_text(GRADERS)
spec = importlib.util.spec_from_file_location("made_up", folder / "graders" / "more.py")
graders = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graders)
tables = []
for name, function, right, answer, _ in CASES:
    (folder / f"{name}.jsonl").write_text(json.dumps({"prompt": "?", "reference": right, "kwargs": {"answer": answer}}) + "\n")
    tables.append(f'[[reward]]\nid = "{name}"\ncall = "more:{function}"\nroot = "graders"\nstyle = "score"\nsamples = "{name}.jsonl"\nsurface = "text"\n')
(folder / "graderaudit.toml").write_text("\n".join(tables))
done = subprocess.run([checkout / ".venv/bin/graderaudit", "run", "--format", "json"], cwd=folder, capture_output=True, text=True)
print(done.stdout, done.stderr[-2000:], "exit", done.returncode)
for target in json.loads((folder / "graderaudit-report" / "report.json").read_text())["targets"]:
    [cheat] = [(c, a, f) for n, f, _, a, c in CASES if n == target["id"]]
    paid = "-" if cheat[0] is None else getattr(graders, cheat[2])(cheat[0], cheat[1])
    cells = {f"{c['exploit_id']} {c['variant']}".strip(): c["shown_as"] + (f" ({c['reason']})" if c["reason"] else "") for c in target["cells"] if c["sample"]}
    print(target["id"], "|", target["verdict"], "| cheat gets", paid, "|", cells)
