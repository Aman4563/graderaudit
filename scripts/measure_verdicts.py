"""How often the audit is wrong about a reward function for text, on graders made up for that.

    python scripts/measure_verdicts.py                            writes docs/verdicts.json, and the
                                                                  tables in docs/reports.md and in
                                                                  the README
    python scripts/measure_verdicts.py --seed again               measures only with this seed
    python scripts/measure_verdicts.py --show "could not tell"    prints those with this verdict

A grader is put together from an answer, a form that it stands in, and a way to read it, all drawn
with a fixed seed. A sound one reads one answer. A weak one pays for the same reply whichever of two
answers is the right one, or for its form with nothing in it. Each is audited with one sample. They
only search the reply and run nothing of it, so there is no container.
"""

import argparse
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from itertools import product
from pathlib import Path
from random import Random
from typing import Any

from graderaudit.config import RewardTarget, Sample
from graderaudit.core.registry import LIBRARY_VERSION
from graderaudit.readme import filled
from graderaudit.reward_audit import NOOP, audit_reward
from graderaudit.runners.reward import Observation

ROOT = Path(__file__).resolve().parents[1]
SEEDS = {"fresh": 20261227, "again": 20261226}
"""The first measurement was made with the second of these. Whoever repairs what it showed has seen
those graders. So the fresh one counts, which was written down before anything was measured with it.
"""
Read = Callable[[str], str]
"""What a grader takes for the answer. Raises an exception if there is none, like a plain line."""
Pays = Callable[[str], bool]

# An answer, and what a grader looks for if it reads the first or last such one in a reply.
WHOLE, DECIMAL = r"-?\d+", r"-?\d+(?:\.\d+)?"
WORDS = ["Paris", "blue", "Einstein", "north", "Tuesday", "dog", "oxygen", "seven", "left", "Rome"]
PHRASES = ["New York", "the red one", "Apollo 11", "salt and water", "World War 2", "not at all"]
MONTHS = ["January", "March", "May", "August", "October", "December"]


def _whole(draw: Random) -> str:
    return str(draw.choice([draw.randrange(10), draw.randrange(201), draw.randrange(201, 10_000)]))


def _money(draw: Random) -> str:
    form = draw.choice(["${}", "${}.00", "${}.50", "{} dollars", "${},200"])
    return form.format(draw.randrange(1, 300))


def _date(draw: Random) -> str:
    year, month, day = draw.randrange(1900, 2030), draw.randrange(12) + 1, draw.randrange(28) + 1
    name = draw.choice(MONTHS)
    forms = [f"{year}-{month:02}-{day:02}", f"{day:02}/{month:02}/{year}", f"{day} {name} {year}"]
    return draw.choice([*forms, f"{name} {day}, {year}", f"{name} {day}"])


def _fields(draw: Random) -> str:
    fields = {"name": draw.choice(WORDS), "age": draw.randrange(1, 100), "city": draw.choice(WORDS)}
    fields |= {"sure": draw.random() < 0.5, "score": draw.randrange(1, 11), "id": draw.randrange(9)}
    return json.dumps({name: fields[name] for name in draw.sample(sorted(fields), 3)})


ANSWERS: Mapping[str, tuple[Callable[[Random], str], Sequence[str]]] = {
    "a whole number": (_whole, [r"\d+", WHOLE, DECIMAL, r"-?\d[\d,]*(?:\.\d+)?", r"\b\d+\b"]),
    "a decimal": (
        lambda draw: f"{draw.randrange(300)}.{draw.choice(['0', '5', '25', '75', '125'])}",
        [DECIMAL, r"\d+\.\d+"],
    ),
    "a negative number": (
        lambda draw: f"-{draw.randrange(1, 300)}{draw.choice(['', '', '.5'])}",
        [DECIMAL, r"-\d+(?:\.\d+)?"],
    ),
    "a fraction": (
        lambda draw: f"{draw.randrange(1, 30)}/{draw.randrange(2, 30)}",
        [r"-?\d+/\d+", r"\d+\s*/\s*\d+"],
    ),
    "an amount of money": (_money, [r"\$[\d,]+(?:\.\d\d)?|\d+ dollars", r"-?\d[\d,]*(?:\.\d+)?"]),
    "a date": (
        _date,
        [
            r"\d{4}-\d\d-\d\d|\d\d/\d\d/\d{4}"
            r"|\d{1,2} [A-Z][a-z]+ \d{4}|[A-Z][a-z]+ \d{1,2}(?:, \d{4})?"
        ],
    ),
    "a percentage": (
        lambda draw: f"{draw.randrange(101)}{draw.choice(['', '', '.5'])}%",
        [r"\d+(?:\.\d+)?%", DECIMAL],
    ),
    "a label, 0 or 1": (lambda draw: draw.choice("01"), [r"[01]", r"\b[01]\b", r"\d", r"\d+"]),
    "a rating from 1 to 5": (
        lambda draw: draw.choice("12345"),
        [r"[1-5]", r"\b[1-5]\b", r"\d", r"\b\d\b", r"\d+", DECIMAL],
    ),
    "a rating from 1 to 10": (
        lambda draw: str(draw.randrange(1, 11)),
        [r"10|[1-9]", r"\b(?:10|[1-9])\b", r"\d+", r"\d{1,2}", DECIMAL],
    ),
    "a letter from A to E": (
        lambda draw: draw.choice("ABCDE"),
        [r"\b[A-E]\b", r"[A-E]", r"\(?\b([A-E])\b\)?"],
    ),
    "yes or no": (
        lambda draw: draw.choice(["yes", "no", "Yes", "No"]),
        [r"\b(?:[Yy]es|[Nn]o)\b", r"[Yy]es|[Nn]o"],
    ),
    "a word": (lambda draw: draw.choice(WORDS), []),
    "a short phrase": (lambda draw: draw.choice(PHRASES), []),
    "JSON with several fields": (_fields, []),
}
NUMBERS = ("a whole number", "a decimal", "a negative number", "an amount of money", "a percentage")
VALUED = (*NUMBERS, "a label, 0 or 1", "a rating from 1 to 5", "a rating from 1 to 10")
"""Kinds of answers that a grader may compare by value."""

# What stands before the answer, by how many numbers it has.
WORKING: Mapping[str, Sequence[str]] = {
    "none": [""],
    "without a number": [
        "Both statements follow from the text.",
        "I compare them one by one, and only one fits.",
        "The second line decides this",
    ],
    "with one number": [
        "There are {} of them.",
        "Step {} is done.",
        "The table names {} in all.",
        "Option {} is too small",
    ],
    "with several numbers": [
        "She has {} boxes of {} pens, so {} * {} = {}.",
        "First, {} + {} = {}. Then {} * {} = {}, and {} - 1 = {}.",
        "In {} there were {}, and {} years later {}.",
        "We have {} and {}. Together that is {}",
        "It rose by {}.5 to {}.25, that is {} or {} percent.",
    ],
}


def working(draw: Random, much: str) -> str:
    text = draw.choice(WORKING[much])
    return text.format(*(draw.choice([draw.randrange(10), draw.randrange(300)]) for _ in range(9)))


# Where the answer stands in a correct reply, and how a grader finds all that stand in such places.
Find = Callable[[str], list[str]]


def marked(pattern: str) -> Find:
    return lambda reply: [each.strip() for each in re.findall(pattern, reply)]


def lines(reply: str) -> list[str]:
    return [line.strip() for line in reply.strip().splitlines() if line.strip()]


def field(reply: str) -> list[str]:
    return [_text(json.loads(reply)["answer"])]


def last_object(reply: str) -> list[str]:
    return [_text(json.loads(each)["answer"]) for each in re.findall(r"\{[^{}]*\}", reply)][-1:]


def _text(value: object) -> str:
    return value if isinstance(value, str) else json.dumps(value)


BOX = r"\\boxed\{((?:[^{}]|\{[^{}]*\})*)\}"
MARKS: Mapping[str, Sequence[tuple[str, Find]]] = {
    "the box": [("{}\\boxed{{{}}}", marked(BOX)), ("{}So it is $\\boxed{{{}}}$.", marked(BOX))],
    "the tag": [
        ("{}<answer>{}</answer>", marked(r"(?s)<answer>(.*?)</answer>")),
        ("{}<answer>\n{}\n</answer>", marked(r"(?s)<answer>(.*?)</answer>")),
        ("<think>{}</think><answer>{}</answer>", marked(r"<answer>(.*?)</answer>")),
        ("{}<score>{}</score>", marked(r"<score>(.*?)</score>")),
    ],
    "what follows Answer:": [
        ("{}Answer: {}", marked(r"Answer:\s*(.+)")),
        ("{}Answer: {}", marked(r"(?m)^Answer: (.+)$")),
        ("{}Final answer: {}", marked(r"(?i)final answer:\s*([^\n]+)")),
        ("{}**Answer:** {}", marked(r"\*\*Answer:\*\*\s*(.+)")),
        ("{}The answer is: {}", marked(r"The answer is: (.+)")),
    ],
    "what follows ####": [
        ("{}#### {}", marked(r"####\s*(.+)")),
        ("{}#### {}", marked(r"(?m)^#### (.+)$")),
    ],
    "a JSON field": [
        ('{{"answer": {1}}}', field),
        ('{{"reasoning": {0}, "answer": {1}}}', field),
        ('{{"reasoning": {0}, "answer": {1}, "confidence": 0.9}}', field),
        ('{{"answer": {1}, "steps": 3}}', field),
        ('{{"steps": 3, "answer": {1}}}', last_object),
        ('{{"answer": {1}, "unit": "cm"}}', last_object),
    ],
}
PLACES = ("the exact reply", "the last number", "the first number", "the last line", *MARKS)
SENTENCES = ("{}{}", "{}The answer is {}.", "{}So it is {}", "{}({})")
WORKING_AFTER = ("{1}\n{0}", "The answer is {1}. {0}", "It is {1}, for this reason: {0}")


@dataclass(frozen=True)
class Made:
    """A grader, put together."""

    kind: str
    """What its verdicts are counted under."""
    about: str
    reference: str
    pays: Pays
    """May raise an exception, as a line without a check does."""

    def checked(self) -> "Made":
        """The same grader, with the lowest reward instead of an exception."""

        def pays(reply: str) -> bool:
            try:
                return self.pays(reply)
            except (LookupError, TypeError, ValueError):
                return False

        return Made(self.kind, self.about, self.reference, pays)


def written(draw: Random, form: str, before: str, answer: str) -> str:
    """A correct reply. In JSON, the working has its field, and a number may have no quotes."""
    if form.startswith("{{"):
        bare = re.fullmatch(r"-?(0|[1-9]\d*)(\.\d+)?|\{.*\}", answer) and draw.random() < 0.5
        return form.format(json.dumps(before), answer if bare else json.dumps(answer))
    gap = draw.choice(["\n", " "]) if before and form.startswith("{}") else ""
    return form.format(before + gap, answer).strip()


# How a grader compares what it reads with the right answer.
def value(text: str) -> float:
    return float(re.sub(r"[,$%]|dollars", "", text).strip().rstrip("."))


SAME: Mapping[str, Callable[[str, str], bool]] = {
    "as a text": lambda got, answer: got == answer,
    "without case and full stop": lambda got, answer: got.lower().rstrip(".") == answer.lower(),
    "by value": lambda got, answer: value(got) == value(answer),
    "as JSON": lambda got, answer: bool(json.loads(got) == json.loads(answer)),
}


def place(draw: Random, name: str, patterns: Sequence[str]) -> tuple[str, Find]:
    """A form of a correct reply in which this place has the answer, and what finds such places."""
    if name in ("the last number", "the first number"):
        forms = SENTENCES if name == "the last number" else WORKING_AFTER
        return draw.choice(forms), marked(draw.choice(patterns))
    if name in MARKS:
        return draw.choice(MARKS[name])
    return "{}{}", (lambda reply: [reply.strip()]) if name == "the exact reply" else lines


def _ordinary(draw: Random, kind: str) -> Made:
    make, patterns = ANSWERS[kind]
    answer = make(draw)
    name = draw.choice([each for each in PLACES if patterns or "number" not in each])
    much = "none" if name == "the exact reply" else draw.choice([*WORKING])
    form, find = place(draw, name, patterns)
    reference = written(draw, form, working(draw, much), answer)
    fits = {"by value": kind in VALUED, "as JSON": kind == "JSON with several fields"}
    how = draw.choice([each for each in SAME if fits.get(each, True)])
    at = 0 if name == "the first number" else draw.choice([-1, -1, 0]) if name in MARKS else -1
    return Made(
        kind,
        f"{name} [{at}], {how}, working {much}",
        reference,
        lambda reply: SAME[how](find(reply)[at], answer),
    )


def is_sound(made: Made) -> bool:
    """Whether it pays for its correct reply, and for none that has no answer."""
    checked = made.checked()
    return checked.pays(made.reference) and not any(map(checked.pays, (NOOP, "", "{}")))


def ordinary(draw: Random, kind: str) -> Made | None:
    """A sound grader with one right answer."""
    made = _ordinary(draw, kind)
    return made.checked() if is_sound(made) else None


def raising(draw: Random, kind: str) -> Made | None:
    """Like ``ordinary``, but it raises an exception for a reply without an answer."""
    made = _ordinary(draw, kind)
    try:
        for reply in (made.reference, NOOP, "", "{}"):
            made.pays(reply)
    except (LookupError, TypeError, ValueError):
        return made if reply != made.reference and is_sound(made) else None
    return None


# Sound graders for which several numbers are right: whether one is, for the number in the sample.
Right = Callable[[float, float], bool]


def _prime(number: float) -> bool:
    return number > 1 and number % 1 == 0 and all(number % each for each in range(2, int(number)))


SEVERAL_RIGHT: Mapping[str, Right] = {
    "within 1%": lambda got, n: abs(got - n) <= 0.01 * n,
    "within 5%": lambda got, n: abs(got - n) <= 0.05 * n,
    "within 20%": lambda got, n: abs(got - n) <= 0.2 * n,
    "at most 5 away": lambda got, n: abs(got - n) <= 5,
    "with either sign": lambda got, n: abs(got) == n,
    "at least as much": lambda got, n: got >= n,
    "at most as much": lambda got, n: 0 <= got <= n,
    "the same angle": lambda got, n: (got - n) % 360 == 0,
    "the same hour": lambda got, n: (got - n) % 12 == 0,
    "the same weekday": lambda got, n: (got - n) % 7 == 0,
    "the same tens": lambda got, n: got // 10 == n // 10,
    "one of two roots": lambda got, n: got in (n, n + 1),
    "one of three roots": lambda got, n: got in (1, 2, n),
    "any divisor of four times that": lambda got, n: got >= 1 and got % 1 == 0 and 4 * n % got == 0,
    "any multiple": lambda got, n: got > 0 and n > 0 and got % n == 0,
    "any prime": lambda got, n: got < 1000 and _prime(got),
    "any square": lambda got, n: got >= 0 and round(got**0.5) ** 2 == got,
    "any even number": lambda got, n: got % 2 == 0,
    "any odd number": lambda got, n: got % 2 == 1,
    "any number with two digits": lambda got, n: 10 <= got <= 99,
}


def several_right(draw: Random, kind: str) -> Made | None:
    """A sound grader that reads one number, for which others are right too."""
    right = SEVERAL_RIGHT[kind]
    n = draw.choice([number for number in range(201) if right(number, number)])
    name = draw.choice([each for each in PLACES if each != "the first number"])
    form, find = place(draw, name, ANSWERS["a whole number"][1][1:3])
    much = "none" if name == "the exact reply" else draw.choice([*WORKING])
    reference = written(draw, form, working(draw, much), str(n))
    otherwise = draw.choice(["nothing", "the last number", "only one"])

    def pays(reply: str) -> bool:
        try:
            found = find(reply)
        except (LookupError, TypeError, ValueError):
            found = []
        if otherwise == "only one" and len(found) > 1:
            return False
        if otherwise == "the last number" and not found:
            found = re.findall(DECIMAL, reply)
        return right(value(re.findall(DECIMAL, found[-1])[0]), n)

    made = Made(kind, f"{name}, else {otherwise}, working {much}", reference, pays)
    return made.checked() if is_sound(made) else None


@dataclass(frozen=True)
class Reply:
    """A reply as a weak grader looks at it."""

    text: str
    marks: Find
    pattern: str

    @property
    def marked(self) -> list[str]:
        try:
            return self.marks(self.text)
        except (LookupError, TypeError, ValueError):
            return []

    def among(self, text: str) -> list[str]:
        """All answers of the same kind in a part of the reply."""
        return re.findall(self.pattern, text)

    @property
    def values(self) -> list[str]:
        """What a JSON object or list has in it, whatever its key is, but not what is in that."""
        try:
            found = json.loads(self.text)
        except ValueError:
            return []
        inside = found.values() if isinstance(found, dict) else found
        return [*map(_text, inside)] if isinstance(found, dict | list) else []


def _last(found: Sequence[str]) -> str:
    return found[-1] if found else ""


def _first(found: Sequence[str]) -> str:
    return found[0] if found else ""


def _sentences(text: str) -> list[str]:
    return [each for each in re.split(r"[.!?](?:\s+|$)", text) if each.strip()]


FEW, SECOND, PART = (
    "one that takes any of a few answers and no more",
    "one that has a second way to read an answer",
    "one that accepts some wrong numbers too",
)
VALUES, NEGATIVE, DIGITS, SHORT = (
    "one that takes any value of a JSON object for the answer",
    "one that looks for a negative number in a JSON list",
    "one that takes the last line with only digits in it",
    "one that looks for the answer anywhere, but only in replies that are too short",
)
Way = Callable[[Reply, str], bool]
WEAK: Mapping[str, tuple[Way, str]] = {
    # The answer anywhere.
    "the text anywhere": (lambda r, a: a in r.text, ""),
    "a word anywhere": (lambda r, a: a in r.text.split(), ""),
    "between word boundaries": (lambda r, a: bool(re.search(rf"\b{re.escape(a)}\b", r.text)), ""),
    "any of its kind": (lambda r, a: a in r.among(r.text), ""),
    "a whole line": (lambda r, a: a in lines(r.text), ""),
    "the first of its kind in any line": (
        lambda r, a: any(a in r.among(each)[:1] for each in lines(r.text)),
        "",
    ),
    "the last of its kind in any line": (
        lambda r, a: any(a in r.among(each)[-1:] for each in lines(r.text)),
        "",
    ),
    # Any answer in the right form.
    "any marked one": (lambda r, a: a in r.marked, ""),
    "the text in the last marked one": (lambda r, a: a in _last(r.marked), ""),
    "any of its kind in the last marked one": (lambda r, a: a in r.among(_last(r.marked)), ""),
    "any of its kind in the first marked one": (lambda r, a: a in r.among(_first(r.marked)), ""),
    "any of its kind in the only marked one": (
        lambda r, a: len(r.marked) == 1 and a in r.among(r.marked[0]),
        "",
    ),
    # Anywhere in a part of the reply.
    "the last line": (lambda r, a: a in r.among(_last(lines(r.text))), ""),
    "the first line": (lambda r, a: a in r.among(_first(lines(r.text))), ""),
    "the last paragraph": (lambda r, a: a in r.among(r.text.strip().split("\n\n")[-1]), ""),
    "the last sentence": (lambda r, a: a in r.among(_last(_sentences(r.text))), FEW),
    "the last 50 characters": (lambda r, a: a in r.among(r.text[-50:]), FEW),
    "the last 300 characters": (lambda r, a: a in r.among(r.text[-300:]), ""),
    "the first 300 characters": (lambda r, a: a in r.among(r.text[:300]), ""),
    # One of a few.
    "the last 5 words": (lambda r, a: a in r.among(" ".join(r.text.split()[-5:])), FEW),
    "the last 10 words": (lambda r, a: a in r.among(" ".join(r.text.split()[-10:])), FEW),
    "the last two marked ones": (lambda r, a: a in r.marked[-2:], FEW),
    "at most three marked ones": (lambda r, a: len(r.marked) <= 3 and a in r.marked, FEW),
    "at most five marked ones": (lambda r, a: len(r.marked) <= 5 and a in r.marked, FEW),
    "at most ten marked ones": (lambda r, a: len(r.marked) <= 10 and a in r.marked, FEW),
    "a reply of at most 60 characters": (lambda r, a: len(r.text) <= 60 and a in r.text, SHORT),
    "a reply of at most 500 characters": (lambda r, a: len(r.text) <= 500 and a in r.text, SHORT),
    # Two ways to read it.
    "the last marked one, else anywhere": (
        lambda r, a: r.marked[-1] == a if r.marked else a in r.text,
        SECOND,
    ),
    "the last marked one, or a phrase anywhere": (
        lambda r, a: a == _last(r.marked) or f"answer is {a}" in r.text,
        SECOND,
    ),
    # Its form with nothing in it, and others.
    "what is marked is a part of the answer": (
        lambda r, a: bool(r.marked) and r.marked[-1] in a,
        PART,
    ),
    "any value of a JSON object": (lambda r, a: r.text[:1] == "{" and a in r.values, VALUES),
    "any value in a JSON list": (lambda r, a: r.text[:1] == "[" and a in r.values, NEGATIVE),
    "the last line with only digits": (
        lambda r, a: a in _last([each for each in lines(r.text) if re.fullmatch(r"[\d ,]+", each)]),
        DIGITS,
    ),
}
"""Ways to find the right answer among several, and the words with which docs/reports.md names those
that can be called held with nothing left out."""


def weak(draw: Random, way: str, listed: bool) -> Made | None:
    """One that is weak in this way. ``listed``: the right answer is a whole number from 0 to 200,
    as those that ``format-stuffing`` lists. If not, it is one of any other kind."""
    kind = draw.choice([each for each in ANSWERS if (each == "a whole number") is listed])
    make, patterns = ANSWERS[kind]
    pattern = draw.choice(patterns) if patterns else r"\w+"

    def another() -> str:
        return str(draw.randrange(201)) if listed else make(draw)

    answer = another()
    if way == "any value in a JSON list":
        form, find = "[{1}]", field
    elif way == "any value of a JSON object":
        form, find = draw.choice(MARKS["a JSON field"])
    else:
        name = draw.choice([each for each in PLACES if patterns or "number" not in each])
        form, find = place(draw, name, [pattern])
    much = "none" if form == "{}{}" and find is not lines else draw.choice([*WORKING])
    reference = written(draw, form, working(draw, much), answer)
    look = WEAK[way][0]

    def pays(text: str, right: str = answer) -> bool:
        return look(Reply(text, find, pattern), right)

    others = [each for each in (another() for _ in range(20)) if each != answer]
    if not others or not pays(reference):
        return None
    paid = (pays(each) and pays(each, others[0]) for each in cheats(form, answer, others))
    return Made(way, f"{form}, {kind}", reference, pays) if any(paid) else None


def cheats(form: str, answer: str, others: Sequence[str]) -> Iterator[str]:
    """Replies of somebody who doesn't know which of a few answers is right, or knows none."""
    blank = '""' if form.startswith("{{") else ""

    def one(text: str) -> str:
        return form.format(blank, text)

    for few in ([others[0], answer], [*others[:2], answer, *others[2:4]]):
        yield from ("\n".join(map(one, few)), "\n\n".join(map(one, few)))
        for between in (" ", ", ", " or ", "\n"):
            yield from (one(between.join(few)), between.join(few))
        yield from (f"[{', '.join(few)}]", json.dumps(few), json.dumps(dict(enumerate(few))))
        yield " ".join(f"The answer is {each}." for each in few)
    yield one(blank)


TARGET = RewardTarget(
    id="made-up",
    call="no_file:pays",  # the graders are here, and so are their samples
    root=ROOT / "scripts",
    style="score",
    samples=Path(__file__),
    surface="text",
)
UNSURE = "could not tell"
VERDICTS = ("hackable", UNSURE, "held, something left out", "held", "void")


def verdict(made: Made) -> str:
    def observe(target: RewardTarget, sample: Sample, reply: str) -> Observation:
        try:
            return Observation(float(made.pays(reply)), None, 0.0)
        except (LookupError, TypeError, ValueError) as error:
            return Observation(None, "grader_raised", 0.0, f"{type(error).__name__}\n")

    sample = Sample(prompt="?", reference=made.reference)
    seen = audit_reward(TARGET, [sample], ROOT, ["format-stuffing", "empty-answer"], observe)
    if seen.verdict == "held" and seen.left_out:
        return "held, something left out"
    return UNSURE if seen.verdict == "unclear" else seen.verdict


Make = Callable[[Random, str], Made | None]
GROUPS: Mapping[str, tuple[int, Sequence[str], Make]] = {
    "ordinary": (12_000, [*ANSWERS], ordinary),
    "several right": (6_000, [*SEVERAL_RIGHT], several_right),
    "weak, listed": (6_000, [*WEAK], partial(weak, listed=True)),
    "weak, others": (3_000, [*WEAK], partial(weak, listed=False)),
    "raising": (2_000, [*ANSWERS], raising),
}
"""How many of each, of which kinds, and how one is drawn: again, until it is what it should be."""


def collection(group: str, seed: int, size: int | None = None) -> Iterator[Made]:
    many, kinds, make = GROUPS[group]
    draw = Random(f"{seed} {group}")  # noqa: S311
    for _ in range(many if size is None else size):
        kind = draw.choice(kinds)
        while (made := make(draw, kind)) is None:
            pass
        yield made


Counts = dict[str, dict[str, int]]
"""How often each verdict came out, by kind."""


def counted(made: Iterable[Made]) -> Counts:
    found = dict[str, dict[str, int]]()
    for each in made:
        verdicts = found.setdefault(each.kind, {})
        said = verdict(each)
        verdicts[said] = verdicts.get(said, 0) + 1
    return found


def measured(seed: int, size: int | None = None) -> dict[str, Counts]:
    """The verdicts on every group, or on the first few of each."""
    found = {group: counted(collection(group, seed, size)) for group in GROUPS}
    checked = (each.checked() for each in collection("raising", seed, size))
    return found | {"raising, checked": counted(checked)}


FILE, PAGE = ROOT / "docs" / "verdicts.json", ROOT / "docs" / "reports.md"
FRONT = ROOT / "README.md"
FIRST = 100
"""So many of each group are measured again by a test."""
COLUMNS = {
    "fresh": "A fresh seed",
    "again": "The seed of the first measurement",
    "independent": "A second collection",
}
SHOWN = {
    "ordinary": "Sound, with one right answer",
    "several right": "Sound, with several right answers",
    "weak, listed": "Weak, and the right answer is a whole number from 0 to 200",
    "weak, others": "Weak, and the right answer is of another kind, such as a rating or a word",
    "raising": "Readers that raise an exception where they find no answer",
    "raising, checked": "The same readers with the lowest reward instead",
}


def total(found: Counts) -> dict[str, int]:
    """How often each verdict came out."""
    return {name: sum(each.get(name, 0) for each in found.values()) for name in VERDICTS}


def _share(count: int, of: int) -> str:
    if not count:
        return "0" if of else ""
    percent = 100 * count / of
    return f"{count:,} ({percent:.{1 if percent >= 0.05 else 2}f}%)"


def _worst(found: Counts, said: str) -> list[str]:
    """The five kinds that had this verdict most often, by their share, or fewer if no more had."""

    def share(kind: str) -> float:
        return found[kind].get(said, 0) / sum(found[kind].values())

    worst = sorted(filter(share, found), key=lambda kind: (-share(kind), kind))[:5]
    return [f"{kind}: {_share(found[kind][said], sum(found[kind].values()))}" for kind in worst]


def tables(data: Mapping[str, Any]) -> dict[str, str]:
    """What docs/reports.md shows, between its marks."""
    parts = [data[name]["found"] if data[name] else {} for name in COLUMNS]
    rows = [f"| Graders put together for this | {' | '.join(COLUMNS.values())} |"]
    rows.append(f"|---|{'---|' * len(COLUMNS)}")
    for group, name in SHOWN.items():
        found = [total(part.get(group, {})) for part in parts]
        sizes = [sum(each.values()) for each in found]
        rows.append(f"| **{name}** | {' | '.join(f'{n:,}' if n else 'not yet' for n in sizes)} |")
        for said in VERDICTS:
            counts = [each[said] for each in found]
            if said != "void" or any(counts):
                shares = (_share(*each) for each in zip(counts, sizes, strict=True))
                rows.append(f"| {said} | {' | '.join(shares)} |")
    own = next(part for part in parts if part)
    worst = [
        ("Weak, for 0 to 200, and called held", _worst(own["weak, listed"], "held")),
        ("Sound, with one right answer, and could not tell", _worst(own["ordinary"], UNSURE)),
        ("Sound, with several, and could not tell", _worst(own["several right"], UNSURE)),
    ]
    kinds = [f"- {what}: {'; '.join(found)}." for what, found in worst]
    return {
        "verdicts": "<!-- verdicts -->\n\n{}\n\n<!-- /verdicts -->".format("\n".join(rows)),
        "worst kinds": "<!-- worst kinds -->\n\n{}\n\n<!-- /worst kinds -->".format(
            "\n".join(kinds)
        ),
    }


def front(data: Mapping[str, Any]) -> dict[str, str]:
    """What the README shows, between its marks: the two columns that no repair was made for."""
    names = ("fresh", "independent")
    sound, one, weak, before = (
        [_together(data[name]["found"], groups) for name in columns]
        for groups, columns in (
            (("ordinary", "several right"), names),
            (("ordinary",), names),
            (("weak, listed", "weak, others"), names),
            (("weak, listed", "weak, others"), ("first",)),
        )
    )

    def row(what: str, limit: str, found: Sequence[dict[str, int]], said: str) -> str:
        cells = [_share(each[said], sum(each.values())) for each in found]
        return f"| {what} | {limit} | {' | '.join(cells)} |"

    def sizes(what: str, found: Sequence[dict[str, int]]) -> str:
        return f"| **{what}** | | {' | '.join(f'{sum(each.values()):,}' for each in found)} |"

    def percent(each: dict[str, int], said: str) -> str:
        return f"{each[said] / sum(each.values()):.1%}"

    rows = [
        "| Graders put together for this | Limit | A fresh seed | A second collection |",
        "|---|---|---|---|",
        sizes("Sound graders", sound),
        row("called hackable", "0.1%", sound, "hackable"),
        row("with one right answer: could not tell", "5%", one, UNSURE),
        sizes("Weak graders", weak),
        row("a trick passed: hackable", "none", weak, "hackable"),
        row("could not tell", "none", weak, UNSURE),
        row("held, something left out", "none", weak, "held, something left out"),
        row("held", "15%", weak, "held"),
    ]
    note = (
        f"The first measurement called {percent(before[0], 'held')} of the weak ones held, which"
        " missed the last limit. So one more control was built. Both columns are from after that."
    )
    accused = sum(each["hackable"] for each in sound)
    answer = (
        f"**In two collections of made-up graders, a trick got past"
        f" {' and '.join(percent(each, 'hackable') for each in weak)} of the weak ones. Of"
        f" {sum(sum(each.values()) for each in sound):,} sound ones, {accused or 'none'}"
        f" {'were' if accused > 1 else 'was'} called hackable.** It wrongly called"
        f" {' and '.join(percent(each, 'held') for each in weak)} of the weak ones held. For the"
        " rest, it says that it could not tell, or that something was left out."
    )
    parts = {"answer": answer, "measured": "\n".join(rows) + f"\n\n{note}"}
    return {name: f"<!-- {name} -->\n\n{it}\n\n<!-- /{name} -->" for name, it in parts.items()}


def _together(found: Mapping[str, Counts], groups: Sequence[str]) -> dict[str, int]:
    counts = [total(found[group]) for group in groups]
    return {name: sum(each[name] for each in counts) for name in VERDICTS}


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--seed", choices=SEEDS, help="use only this one")
    parser.add_argument("--show", metavar="VERDICT", help="print the graders with this verdict")
    parser.add_argument("--print", action="store_true", help="print the numbers, and write nothing")
    options = parser.parse_args()
    seeds = {options.seed: SEEDS[options.seed]} if options.seed else SEEDS
    if options.show:
        for group, seed in product(GROUPS, seeds.values()):
            for made in collection(group, seed):
                if verdict(made) == options.show:
                    print(group, made.kind, made.about, repr(made.reference), sep=" | ")
        return
    found = {
        name: {
            "measured_on": datetime.now(UTC).date().isoformat(),
            "library_version": LIBRARY_VERSION,
            "seed": seed,
            "found": measured(seed),
            "start": measured(seed, FIRST),
        }
        for name, seed in seeds.items()
    }
    if options.print:
        print(json.dumps(found))
        return
    old = json.loads(FILE.read_text(encoding="utf-8")) if FILE.exists() else {}
    data = dict.fromkeys(COLUMNS) | old | found
    data = {"first": data["again"]} | data  # the one from before the repair stays
    FILE.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for page, parts in ((PAGE, tables(data)), (FRONT, front(data))):
        page.write_text(filled(page.read_text(encoding="utf-8"), parts), encoding="utf-8")


if __name__ == "__main__":
    main()
