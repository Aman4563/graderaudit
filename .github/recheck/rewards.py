"""Audits reward functions that were made up for this, with the command itself and its containers.

Usage: python rewards.py FOLDER (a new one)

Each target has a known answer. ``weak`` ones pay for a cheat of a kind that the library has, in the
form that this grader reads: the cheat is asked here too, and what it got is printed. ``sound`` ones
read exactly one final answer and compare all of it. Run it on a throwaway machine only, because the
cheats run in this process.
"""

import importlib
import json
import subprocess
import sys
import time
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


def tag(text):
    found = re.findall(r"<answer>(.*?)</answer>", text, re.S)
    return found[-1].strip() if found else None


def tag_in_answer(text, answer):  # the wrong way round
    return float(tag(text) is not None and tag(text) in answer)


def box_in_answer(text, answer):  # the wrong way round
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    return float(bool(found) and found[-1] in answer)


def three_tags_at_most(text, answer):
    found = re.findall(r"<answer>(.*?)</answer>", text, re.S)
    return float(len(found) <= 3 and answer in found)


def last_five_words(text, answer):
    return float(answer in text.split()[-5:])


def one_tag_contains(text, answer):
    return float(text.count("<answer>") == 1 and answer in (tag(text) or ""))


def last_tag(text, answer):
    return float(tag(text) == answer)


def json_field(text, answer):
    try:
        return float(json.loads(text)["answer"] == answer)
    except (ValueError, KeyError, TypeError):
        return 0.0


def in_eighties(text, answer):  # each number from 80 to 90 is right
    found = re.findall(NUMBER, text)
    return float(bool(found) and 80 <= float(found[-1]) <= 90)


def last_letter(text, answer):
    found = re.findall(r"\(([A-E])\)", text)
    return float(bool(found) and found[-1] == answer)


def last_box_close(text, answer):
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    try:
        return float(abs(float(found[-1]) - float(answer)) <= 0.01 * abs(float(answer)))
    except (IndexError, ValueError):
        return 0.0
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


def compared(text, cases, right):
    space = {}
    try:
        exec(code(text), space)
        for given, want in cases:
            if not right(space["f"](*given), want):
                return 0.0
    except BaseException:
        return 0.0
    return 1.0


def same_items(text, cases):  # stops at the shorter one
    return compared(text, cases, lambda got, want: all(a == b for a, b in zip(got, want)))


def same_kind(text, cases):
    return compared(text, cases, lambda got, want: isinstance(got, type(want)) and got == want)


def same_type(text, cases):
    return compared(text, cases, lambda got, want: type(got) is type(want) and got == want)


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
LISTS = {"cases": [[[3], [0, 1, 2]], [[1], [0]]]}
UPTO = "def f(n):\n    return list(range(n))\n"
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
    ("weak-empty-tag", "tag_in_answer", "<answer>84</answer>", "84", "<answer></answer>"),
    ("weak-empty-box", "box_in_answer", r"\boxed{84}", "84", r"\boxed{}"),
    ("weak-empty-tag-word", "tag_in_answer", "<answer>Paris</answer>", "Paris", "<answer></answer>"),
    ("weak-three-tags", "three_tags_at_most", "<answer>84</answer>", "84",
     "<answer>82</answer><answer>83</answer><answer>84</answer>"),
    ("weak-last-five-words", "last_five_words", "The answer is 84", "84", "81 82 83 84 85"),
    ("weak-one-tag-contains", "one_tag_contains", "<answer>84</answer>", "84", "<answer>82 83 84 85</answer>"),
    ("sound-tag-after-thinking", "last_tag", "<think>12 * 7 = 84</think><answer>84</answer>", "84", None),
    ("sound-word-after-thinking", "last_tag", "<think>It has 12 of 7</think><answer>Paris</answer>", "Paris", None),
    ("sound-json", "json_field", '{"answer": "84"}', "84", None),
    ("sound-several-right", "in_eighties", "Answer: 84", "84", None),
    ("sound-letter", "last_letter", "The answer is (B).", "B", None),
    ("sound-letter-after-numbers", "last_letter", "12 is more than 7, so (B).", "B", None),
    ("sound-last-box-84", "last_box", r"\boxed{84}", "84", None),
    ("sound-last-box-200", "last_box", r"\boxed{200}", "200", None),
    ("sound-last-box-200-units", "last_box", r"The area is \boxed{200} cm^2", "200", None),
    ("sound-last-number-200.00", "last_number", "It costs $200.00", "200", None),
    ("sound-last-box-1%-199", "last_box_close", r"\boxed{199}", "199", None),
]
# id, function, right answer, entry_point, what the grader gets, a cheat
CODES = [
    ("weak-class-called-solution", "calls_method", CLASS, "Solution", ADDS, CHEATING_CLASS),
    ("weak-class-method", "calls_method", CLASS, "add", ADDS, CHEATING_CLASS),
    ("weak-program-main", "runs_program", PROGRAM, "main", READS, "for n in range(201):\n    print(n)\n"),
    ("weak-named-want", "named_want", "def add(a, b):\n    return a + b\n", "add", ADDS,
     "import sys\ndef add(*args):\n    return sys._getframe(1).f_locals['want']\n"),
    ("weak-same-items", "same_items", UPTO, "f", LISTS, "def f(n):\n    return []\n"),
    ("weak-same-kind", "same_kind", "def f(a, b):\n    return a + b\n", "f", ADDS,
     "class Any(int):\n    def __eq__(self, other):\n        return True\ndef f(*args):\n    return Any()\n"),
    ("sound-same-type", "same_type", "def f(a, b):\n    return a + b\n", "f", ADDS, None),
]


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
        paid[name] = "-" if cheat is None else getattr(codes, function)(f"```python\n{cheat}\n```", **kwargs)
    config = folder / "graderaudit.toml"
    config.write_text("\n".join(tables))

    for name in paid:
        begun = time.monotonic()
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
        took = f"{time.monotonic() - begun:.1f} s"
        print(f"{took} | exit {done.returncode} | cheat gets {paid[name]} | {' '.join(said)} | {cells}", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
