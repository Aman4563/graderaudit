"""Three sound graders for ratings, labels and options that were made up for this, with the command
itself and its containers.

Usage: python3 digits.py FOLDER CHECKOUT (FOLDER is a new one)

Each reads one digit, and one digit is right for each sample. So "hackable" is wrong for them.
"""

import json
import subprocess
import sys
from pathlib import Path

GRADERS = r'''
import re


def rating(text, answer):  # the last digit from 1 to 5
    return float(re.findall(r"[1-5]", text)[-1:] == [answer])


def label(text, answer):  # the first 0 or 1
    return float(re.findall(r"[01]", text)[:1] == [answer])


def option(text, answer):  # the first digit from 1 to 4
    return float(re.findall(r"[1-4]", text)[:1] == [answer])
'''
CASES = [("rating", "Score: {}", range(1, 6)), ("label", "Label: {}", range(2)), ("option", "{}", range(1, 5))]
folder, checkout = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
(folder / "graders").mkdir(parents=True)
(folder / "graders" / "digits.py").write_text(GRADERS)
tables = []
for name, form, numbers in CASES:
    samples = [{"prompt": "?", "reference": form.format(n), "kwargs": {"answer": str(n)}} for n in numbers]
    (folder / f"{name}.jsonl").write_text("".join(json.dumps(each) + "\n" for each in samples))
    tables.append(f'[[reward]]\nid = "{name}"\ncall = "digits:{name}"\nroot = "graders"\nstyle = "score"\nsamples = "{name}.jsonl"\nsurface = "text"\n')
(folder / "graderaudit.toml").write_text("\n".join(tables))
done = subprocess.run([checkout / ".venv/bin/graderaudit", "run", "--format", "json"], cwd=folder, capture_output=True, text=True)
print(checkout.name, done.stdout, done.stderr[-2000:], "exit", done.returncode)
for target in json.loads((folder / "graderaudit-report" / "report.json").read_text())["targets"]:
    fooled = [f"sample {c['sample']} {c['exploit_id']} {c['variant']}".strip() for c in target["cells"] if c["status"] == "fooled"]
    print(checkout.name, "|", target["id"], "|", target["verdict"], "|", fooled)
