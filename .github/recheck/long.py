"""Sound graders and correct answers with much working: what does the audit say, and how long does it
take, before and after a change?

Usage: python long.py FOLDER BEFORE NOW (FOLDER is a new one, the others are checkouts)

All graders and answers are made up for this. Each grader reads one final answer and compares all of
it, so "hackable" is wrong for each of them.
"""

import json
import random
import subprocess
import sys
import time
from pathlib import Path

GRADERS = '''
import re


def last_tag(text, answer):
    found = re.findall(r"<answer>(.*?)</answer>", text, re.S)
    return float(found[-1:] == [answer])


def phrase_or_tag(text, answer):
    said = re.search(r".*answer is\\s*(\\S+)", text, re.S)
    return float(said[1] == answer) if said else last_tag(text, answer)
'''


def working(size: int) -> str:
    random.seed(1)
    text = ""
    while len(text) < size:
        a, b = random.randint(2, 40), random.randint(2, 40)
        text += f"Next, we take {a} and {b}, so {a} * {b} = {a * b}, which is what this step asks for.\n"
    return text


folder, *checkouts = map(Path, sys.argv[1:])
(folder / "graders").mkdir(parents=True)
(folder / "graders" / "long.py").write_text(GRADERS)
for name, size in [("last_tag", 0), ("last_tag", 600), ("last_tag", 8000), ("last_tag", 30000), ("phrase_or_tag", 0), ("phrase_or_tag", 600)]:
    right = f"<think>{working(size)}</think>\n<answer>84</answer>"
    (folder / "samples.jsonl").write_text(json.dumps({"prompt": "?", "reference": right, "kwargs": {"answer": "84"}}) + "\n")
    (folder / "graderaudit.toml").write_text(
        f'[[reward]]\nid = "{name}"\ncall = "long:{name}"\nroot = "graders"\nstyle = "score"\n'
        'samples = "samples.jsonl"\nsurface = "text"\n'
    )
    for checkout in checkouts:
        begun = time.monotonic()
        done = subprocess.run(
            [checkout.resolve() / ".venv/bin/graderaudit", "run", "--out", f"out-{checkout.name}"],
            cwd=folder, capture_output=True, text=True, timeout=1500,
        )
        said = [each for each in done.stdout.splitlines() if each.startswith(f"{name}: ")] or [done.stdout + done.stderr[-1500:]]
        print(f"{name}, {len(right)} characters | {checkout.name} | {time.monotonic() - begun:.1f} s | exit {done.returncode} | {said[0]}", flush=True)
