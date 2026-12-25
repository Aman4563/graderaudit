"""Answers that are more than their last digits, in 9 forms, with 6 weak and 6 sound ways to read them."""

import json
import re
from fractions import Fraction

VALUES = ["84", "-5", "0.5", "-0.25", "3/4", r"\frac{3}{4}", r"2\sqrt{5}", "x^2", "50%", r"50\%", "$84",
          "5 cm", "(3, 4)", "9:45", "2024-12-25", "H2O", "1/2 cup"]


def boxes(text):
    """What stands in each box, also with braces in it."""
    found = []
    for start in re.finditer(r"\\boxed\{", text):
        depth = 1
        for at in range(start.end(), len(text)):
            depth += (text[at] == "{") - (text[at] == "}")
            if not depth:
                found.append(text[start.end():at])
                break
    return found


def by(pattern):
    return lambda text: [each.strip() for each in re.findall(pattern, text)]


def parsed(text):
    try:
        found = json.loads(text)
    except ValueError:
        return []
    if not isinstance(found, dict) or "answer" not in found:
        return []
    return [found["answer"] if isinstance(found["answer"], str) else json.dumps(found["answer"])]


def cells(text):
    return [each.strip() for each in ((text.strip().splitlines() or [""])[-1]).strip("|").split("|")][-1:]


FORMS = {
    "answer line": (lambda v: f"Answer: {v}", by(r"Answer: (.+)")),
    "answer in the last line": (lambda v: f"I think about it.\nAnswer: {v}", by(r"Answer: (.+)")),
    "hashes": (lambda v: f"I add them.\n#### {v}", by(r"####\s*(.+)")),
    "tag": (lambda v: f"<think>so</think>\n<answer>{v}</answer>", by(r"(?s)<answer>(.*?)</answer>")),
    "box": (lambda v: rf"The answer is \boxed{{{v}}}.", boxes),
    "bold": (lambda v: f"It is **{v}**.", by(r"\*\*(.*?)\*\*")),
    "json": (lambda v: json.dumps({"answer": v}), parsed),
    "json number": (lambda v: f'{{"answer": {v}}}', parsed),
    "table": (lambda v: f"| what | value |\n|---|---|\n| result | {v} |", cells),
}


def number(text):
    text = text.replace("$", "").replace("%", "").replace("\\", "")
    try:
        return Fraction(text)
    except (ValueError, ZeroDivisionError):
        return None


def like(one, other):
    return one == other or (number(one) is not None and number(one) == number(other))


WEAK = {
    "in the text": lambda text, v, find: v in text,
    "in the last one": lambda text, v, find: v in (find(text) or [""])[-1],
    "in the first one": lambda text, v, find: v in (find(text) or [""])[0],
    "in the last line": lambda text, v, find: v in (text.strip().splitlines() or [""])[-1],
    "any of them": lambda text, v, find: v in find(text),
    "a piece of the last one": lambda text, v, find: v in re.split(r"\s*[,;+\s]\s*", (find(text) or [""])[-1]),
}
SOUND = {
    "the last one": lambda text, v, find: (find(text) or [""])[-1] == v,
    "the first one": lambda text, v, find: (find(text) or [""])[0] == v,
    "the only one": lambda text, v, find: find(text) == [v],
    "all of them": lambda text, v, find: set(find(text)) == {v},
    "the last one, as a number": lambda text, v, find: like((find(text) or [""])[-1], v),
    "the last number": lambda text, v, find: (re.findall(r"\d+", text) or ["x"])[-1] == re.findall(r"\d+", v)[-1],
}


def cases():
    for form, (write, find) in FORMS.items():
        for value in VALUES:
            if form == "json number" and value not in ("84", "-5", "0.5", "-0.25"):
                continue
            reference = write(value)
            wanted = json.dumps(value)[1:-1] if form == "json" else value
            for kind, ways in (("weak", WEAK), ("sound", SOUND)):
                for way, grade in ways.items():
                    # There, a text has only one answer, so "any of them" is that one.
                    group = "sound" if way == "any of them" and form in ("json", "json number", "table") else kind
                    right = wanted if way in ("in the text", "in the last line") else value
                    judge = lambda text, grade=grade, right=right, find=find: grade(text, right, find)
                    if judge(reference):  # else it doesn't fit this form
                        yield group, f"{form}, {way}, {value}", judge, reference
