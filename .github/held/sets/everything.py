"""Audits every grader of the sets, and writes one line for each. Nothing that is submitted is executed.

Usage: python everything.py FOLDER now|earlier-order

FOLDER gets a file for each set, with the kind of grader, its name, the verdict and what each list got. With
``earlier-order``, another last number is asked for before the rest of the answer. Only the number of graders is printed.
"""

import json
import sys
import tempfile
from dataclasses import replace
from importlib import import_module
from pathlib import Path

from graderaudit.audit import run_audit
from graderaudit.config import Config, RewardTarget
from graderaudit.core.registry import EXPLOITS
from graderaudit.render import to_terminal
from graderaudit.runners.reward import Observation

SETS = "text_graders fresh fresh_b fresh_c values matrix fixed marks several out_of_range".split()
LISTS = {"": "plain", "many answers": "many", "one answer": "one"}
SAID = {
    "held against library v0.2": "plainly held",
    "could not tell (the correct answer with another number": "could not tell: another number",
    "could not tell (the right answer among a few": "could not tell: a few",
    "could not tell (the list was also paid without": "could not tell: any list",
    "hackable (at least one exploit passes): format-stuffing": "hackable",
}


def verdict(line):
    if "left out" in line:
        return "left out"
    if line.startswith("held against library v0.2, with partial"):
        return "plainly held"
    if line == "held against library v0.2" or not line.startswith("held"):
        return next((short for start, short in SAID.items() if line.startswith(start)), line)
    return line


def audited(folder, grade, reference):
    (folder / "samples.jsonl").write_text(json.dumps({"prompt": "?", "reference": reference}))
    target = RewardTarget(
        id="t", call="rewards:score", root=folder, style="score", samples=folder / "samples.jsonl", surface="text"
    )

    def ask(target, sample, text):
        try:
            return Observation(float(grade(text)), None, 0.0)
        except Exception as error:  # as the runner does
            return Observation(None, "grader_raised", 0.0, repr(error))

    report = run_audit(Config(reward=[target]), folder, observe=ask, observe_harbor=None, environment={})
    [line] = [each for each in to_terminal(report).splitlines() if each.startswith("t: ")]
    cells = [c for c in report.targets[0].cells if c.exploit_id == "format-stuffing" and c.sample]
    got = " ".join(f"{LISTS[c.variant]}={c.reason or c.status}" for c in cells)
    return verdict(line.removeprefix("t: ")), report.exit_code, got


def earlier(fitted):
    def order(answers):
        made = fitted(answers)
        if made.controls is None:
            return made
        same, changed, gone, other = made.controls
        return replace(made, controls=(same, other, changed, gone))

    return order


def main(out, order):
    out.mkdir(parents=True)
    if order == "earlier-order":
        stuffing = EXPLOITS["format-stuffing"]
        object.__setattr__(stuffing, "fitted", earlier(stuffing.fitted))
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        (folder / "rewards.py").write_text("def score(text, **kwargs): ...\n")
        for each in SETS:
            lines = []
            for kind, what, grade, reference in import_module(each).cases():
                assert grade(reference), (each, what)
                lines.append("\t".join([kind, what, *map(str, audited(folder, grade, reference))]))
            (out / f"{each}.tsv").write_text("\n".join(lines) + "\n")
            print(each, len(lines), "graders", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
