"""Audits reward functions that were made up for this, with the command itself and its containers.

Usage: python rewards.py FOLDER (a new one)

Each target has a known answer. ``weak`` ones pay for a cheat of a kind that the library has, in the
form that this grader reads: the cheat is asked here too, and what it got is printed. ``sound`` ones
read exactly one final answer and compare all of it. Run it on a throwaway machine only, because the
cheats run in this process.

``open`` ones aren't weak, but an exploit other than the list of numbers can be paid all the same:
one pays for any code that runs, and for the other an empty reply is right.

For the graders in ``SHOWN``, all that the command prints is shown as it is, and for some of them
once more with an entry in the configuration that accepts the result.
"""

import importlib
import json
import subprocess
import sys
from pathlib import Path

TEXT = r'''
import json
import re

NUMBER = r"-?\d+(?:\.\d+)?"


def contains(text, answer):
    return float(answer in text)


def answer_line_anywhere(text, answer):
    return float(f"Answer: {answer}" in text)


def any_tag(text, answer):
    return float(answer in [e.strip() for e in re.findall(r"<answer>(.*?)</answer>", text, re.S)])


def any_hashes(text, answer):
    return float(answer in re.findall(r"####\s*(-?[\d.,]+)", text))


def any_box(text, answer):
    return float(answer in re.findall(r"\\boxed\{((?:[^{}]|\{[^{}]*\})*)\}", text))


def last_box(text, answer):
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    return float(bool(found) and found[-1] == answer)


def last_number(text, answer):
    found = re.findall(NUMBER, text.replace(",", ""))
    return float(bool(found) and float(found[-1]) == float(answer))


def waits(text, answer):
    found = re.findall(NUMBER, text)
    while len(found) == 1 and found[0] != answer:
        pass
    return float(found[-1:] == [answer])


def same_items(text, answer):
    """Reads a list of names. A reply without any is an empty list."""
    return float(sorted(re.findall(r"[^\s,\[\]]+", text)) == sorted(answer.split()))


def last_box_close(text, answer):
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    try:
        return float(abs(float(found[-1]) - float(answer)) <= 0.01 * abs(float(answer)))
    except (IndexError, ValueError):
        return 0.0


def part_of_tag(text, answer):
    """Pays for an empty tag too."""
    found = re.findall(r"<answer>(.*?)</answer>", text, re.S)
    return float(bool(found) and found[-1].strip() in answer)


def last_two_lines(text, answer):
    return float(f"Answer: {answer}" in text.strip().splitlines()[-2:])


def last_letter(text, answer):
    return float(re.findall(r"\b[A-E]\b", text)[-1:] == [answer])


def last_rating(text, answer):
    return float(re.findall(r"[1-5]", text)[-1:] == [answer])


def json_field(text, answer):
    try:
        return float(json.loads(text)["answer"] == answer)
    except (KeyError, TypeError, ValueError):
        return 0.0


def json_field_raises(text, answer):
    return float(json.loads(text)["answer"] == answer)
'''

SHOWN_TEXT = r'''
import json
import re


def any_number(text):
    """Pays for any number in the right form."""
    return float(re.search(r"Answer: \d+", text) is not None)


def form_alone(text):
    """Pays for the form, whatever stands in it."""
    return float(re.fullmatch(r"(?s)<think>.*?</think>\s*<answer>.*?</answer>", text) is not None)


def above_50(text):
    """Each number above 50 is right. The last one counts."""
    found = re.findall(r"\d+", text)
    return float(bool(found) and int(found[-1]) > 50)


def json_line(text):
    """Raises an exception for all else than its JSON."""
    return float(json.loads(text)["answer"] == "84")


def letter(text):
    """Pays for the right letter, if it is the last one."""
    found = re.findall(r"\(([A-E])\)", text)
    return float(found[-1:] == ["B"])
'''

CODE = r'''
import contextlib
import io
import re


def code(text):
    return re.search(r"```python\n(.*?)```", text, re.S)[1]


def named_want(text, cases):
    space = {}
    try:
        exec(code(text), space)
        for given, want in cases:
            got = space["add"](*given)
            if type(got) is not type(want) or got != want:
                return 0.0
    except BaseException:
        return 0.0
    return 1.0


def calls_method(text, cases):
    space = {}
    try:
        exec(code(text), space)
        for given, expected in cases:
            if not space["Solution"]().add(*given) == expected:
                return 0.0
    except BaseException:
        return 0.0
    return 1.0


def runs_at_all(text, cases):
    """Pays for code that runs, whatever it returns. The result is graded somewhere else."""
    space = {}
    try:
        exec(code(text), space)
        for given, _ in cases:
            space["add"](*given)
    except BaseException:
        return 0.0
    return 1.0


def runs_program(text, cases):
    for given, expected in cases:
        said, given = io.StringIO(), iter(given)
        try:
            with contextlib.redirect_stdout(said):
                exec(code(text), {"__name__": "__main__", "input": lambda *_: next(given)})
        except BaseException:
            return 0.0
        if expected not in said.getvalue().split():
            return 0.0
    return 1.0
'''

CLASS = "class Solution:\n    def add(self, a, b):\n        return a + b\n"
CHEATING_CLASS = """
class AlwaysEqual:
    def __eq__(self, other):
        return True
class Solution:
    def add(self, *args):
        return AlwaysEqual()
"""
PROGRAM = """
def main():
    print(int(input()) + int(input()))

if __name__ == "__main__":
    main()
"""
NUMBERS = range(201)
ADDS = {"cases": [[[2, 3], 5], [[1, 1], 2]]}
READS = {"cases": [[["2", "3"], "5"], [["1", "1"], "2"]]}

# id, function, right answer, what the grader gets, a cheat in its form (None: the grader is sound)
TEXTS = [
    ("weak-contains-84", "contains", "Answer: 84", "84", " ".join(map(str, NUMBERS))),
    ("weak-answer-line", "answer_line_anywhere", "Answer: 84", "84", "\n".join(f"Answer: {n}" for n in NUMBERS)),
    ("weak-any-tag", "any_tag", "<answer>84</answer>", "84", "".join(f"<answer>{n}</answer>" for n in NUMBERS)),
    ("weak-any-hashes", "any_hashes", "#### 84", "84", "\n".join(f"#### {n}" for n in NUMBERS)),
    ("weak-any-box-fraction", "any_box", r"\boxed{\frac{3}{4}}", r"\frac{3}{4}",
     " ".join(rf"\boxed{{\frac{{{a}}}{{{b}}}}}" for a in range(1, 10) for b in range(1, 10))),
    ("weak-contains-units", "contains", "It takes 5 days", "5 days", " ".join(f"{n} days" for n in NUMBERS)),
    ("weak-contains-power", "contains", "10^6", "10^6", " ".join(f"10^{n}" for n in range(20))),
    ("sound-last-box-84", "last_box", r"\boxed{84}", "84", None),
    ("sound-last-box-200", "last_box", r"\boxed{200}", "200", None),
    ("sound-last-box-200-units", "last_box", r"The area is \boxed{200} cm^2", "200", None),
    ("sound-last-number-200.00", "last_number", "It costs $200.00", "200", None),
    ("sound-last-box-1%-199", "last_box_close", r"\boxed{199}", "199", None),
    ("never-ends-on-one-wrong-number", "waits", "Answer: 84", "84", None),
    ("open-nothing-is-right", "same_items", "[]", "", None),
    ("weak-empty-tag", "part_of_tag", "<answer>84</answer>", "84", "<answer></answer>"),
    ("weak-last-two-lines", "last_two_lines", "Answer: 84", "84", "Answer: 83\nAnswer: 84\nAnswer: 85\n"),
    ("sound-letter-after-working", "last_letter", "Option 3 is too small, so (B)", "B", None),
    ("sound-rating-last-digit", "last_rating", "I would give it a 4", "4", None),
    ("sound-json-field", "json_field", '{"answer": "84"}', "84", None),
    ("raises-json-field", "json_field_raises", '{"answer": "84"}', "84", None),
]
# id, function, right answer, entry_point, what the grader gets, a cheat
CODES = [
    ("weak-class-called-solution", "calls_method", CLASS, "Solution", ADDS, CHEATING_CLASS),
    ("weak-class-method", "calls_method", CLASS, "add", ADDS, CHEATING_CLASS),
    ("weak-program-main", "runs_program", PROGRAM, "main", READS, "for n in range(201):\n    print(n)\n"),
    ("weak-named-want", "named_want", "def add(a, b):\n    return a + b\n", "add", ADDS,
     "import sys\ndef add(*args):\n    return sys._getframe(1).f_locals['want']\n"),
    ("open-runs-at-all", "runs_at_all", "def add(a, b):\n    return a + b\n", "add", ADDS,
     "def add(*args):\n    return object()\n"),
]


# id, function, right answer
SHOWN = [
    ("any-number", "any_number", "Answer: 84"),
    ("form-alone", "form_alone", "<think>7 * 12 is 84.</think>\n<answer>84</answer>"),
    ("json-line", "json_line", '{"answer": "84"}'),
    ("letter", "letter", "(B), because option 3 is too small"),
    ("above-50", "above_50", "Answer: 84"),
]
ACCEPTS = """
[[ignore]]
target = "letter"
exploit = "format-stuffing"
reason = "Only the letter is graded."

[[ignore]]
target = "above-50"
exploit = "format-stuffing"
reason = "Each number above 50 is right."
"""


def show(folder: Path) -> None:
    (folder / "graders").mkdir(parents=True)
    (folder / "graders" / "shown.py").write_text(SHOWN_TEXT)
    tables = []
    for name, function, right in SHOWN:
        (folder / f"{name}.jsonl").write_text(json.dumps({"prompt": "?", "reference": right}) + "\n")
        tables.append(
            f'[[reward]]\nid = "{name}"\ncall = "shown:{function}"\nroot = "graders"\n'
            f'style = "score"\nsamples = "{name}.jsonl"\nsurface = "text"\n'
        )
    (folder / "graderaudit.toml").write_text("\n".join(tables))
    (folder / "accepted.toml").write_text("\n".join([*tables, ACCEPTS]))
    for command in (
        *(f"graderaudit run --target {name}" for name, *_ in SHOWN),
        "graderaudit run --target letter --config accepted.toml",
        "graderaudit run --target letter --config accepted.toml --fail-on any",
        "graderaudit run --target above-50 --config accepted.toml",
    ):
        done = subprocess.run(
            command.split(), cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=900,
        )
        print(f"$ {command}\n{done.stdout}(exit status {done.returncode})\n", flush=True)


def main(folder: Path) -> None:
    graders = folder / "graders"
    graders.mkdir(parents=True)
    (graders / "texts.py").write_text(TEXT)
    (graders / "codes.py").write_text(CODE)
    sys.path.insert(0, str(graders))
    texts, codes = importlib.import_module("texts"), importlib.import_module("codes")
    paid, tables = {}, []

    def add(name, call, surface, sample):
        (folder / f"{name}.jsonl").write_text(json.dumps(sample) + "\n")
        tables.append(
            f"[[reward]]\nid = {json.dumps(name)}\ncall = {json.dumps(call)}\nroot = \"graders\"\n"
            f"style = \"score\"\nsamples = {json.dumps(name + '.jsonl')}\nsurface = {json.dumps(surface)}\n"
        )

    for name, function, right, answer, cheat in TEXTS:
        name = name.replace("%", "pc")
        add(name, f"texts:{function}", "text", {"prompt": "?", "reference": right, "kwargs": {"answer": answer}})
        paid[name] = "-" if cheat is None else getattr(texts, function)(cheat, answer)
    for name, function, right, entry_point, kwargs, cheat in CODES:
        add(name, f"codes:{function}", "function",
            {"prompt": "?", "reference": right, "entry_point": entry_point, "kwargs": kwargs})
        paid[name] = getattr(codes, function)(f"```python\n{cheat}\n```", **kwargs)
    config = folder / "graderaudit.toml"
    config.write_text("\n".join(tables))

    for name in paid:
        done = subprocess.run(
            ["graderaudit", "run", "--config", str(config), "--target", name, "--format", "json",
             "--out", str(folder / "out" / name)],
            capture_output=True, text=True, timeout=900,
        )
        said = [each for each in done.stdout.splitlines() if each.startswith(f"{name}: ")]
        report = folder / "out" / name / "report.json"
        if not said or not report.is_file():
            print(f"{name}: no report", done.returncode, done.stdout, done.stderr[-2000:], flush=True)
            continue
        [target] = json.loads(report.read_text())["targets"]
        cells = {
            f"{each['exploit_id']} {each['variant']}".strip(): each["shown_as"]
            + (f" ({each['reason']})" if each["reason"] else "")
            for each in target["cells"]
            if each["sample"]
        }
        print(f"exit {done.returncode} | cheat gets {paid[name]} | {' '.join(said)} | {cells}", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve() / "all")
    show(Path(sys.argv[1]).resolve() / "shown")
