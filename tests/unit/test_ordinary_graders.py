"""What the audit says about reward functions for text as people write them, all made up.

``ordinary_verdicts.txt`` has the verdicts. In its first part, a row is a correct answer and the
place that a grader reads. The columns are a sound grader and four that are weak in a usual way,
each with four signs: for a correct reply without working before the answer, with working that has
no number, with one number, and with several. The second part has other graders, with one sign each.

If a verdict should change, write the file anew and read what moved:

    python tests/unit/test_ordinary_graders.py

Those for code are in ``tests/docker/test_code_kinds.py``, because they run what they get.
"""

import json
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from difflib import SequenceMatcher
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from measure_verdicts import BOX, DECIMAL, TARGET, lines, value  # noqa: E402

from graderaudit.config import RewardTarget, Sample  # noqa: E402
from graderaudit.core.registry import LIBRARY_VERSION  # noqa: E402
from graderaudit.render import to_terminal  # noqa: E402
from graderaudit.report import AuditReport, TargetReport  # noqa: E402
from graderaudit.reward_audit import audit_reward  # noqa: E402
from graderaudit.runners.reward import Observation  # noqa: E402

FILE = Path(__file__).with_name("ordinary_verdicts.txt")
SIGNS = {
    "held": "=",
    "left out": "-",
    "unclear": "?",
    "hackable": "!",
    "void": "x",
}
ABOUT = """\
=  held    -  held, something left out    ?  could not tell    !  hackable    .  doesn't fit
Four signs: no working, working without a number, with one, with several."""

Grade = Callable[[str, str], float]
"""The reward for a reply, given the right answer."""
Given = tuple[str, str] | tuple[str, str, list[str]]
"""A correct reply, the right answer, and other correct replies."""


def audited(grade: Grade, *samples: Given) -> TargetReport:
    def observe(target: RewardTarget, sample: Sample, reply: str) -> Observation:
        try:
            return Observation(float(grade(reply, sample.kwargs["answer"])), None, 0.0)
        except (LookupError, TypeError, ValueError) as error:
            return Observation(None, "grader_raised", 0.0, f"{type(error).__name__}\n")

    given = [
        Sample(
            prompt="?", reference=reply, alternatives=more[0] if more else [], kwargs={"answer": a}
        )
        for reply, a, *more in samples
    ]
    return audit_reward(TARGET, given, ROOT, ["format-stuffing", "empty-answer"], observe)


def sign(grade: Grade, *samples: Given) -> str:
    seen = audited(grade, *samples)
    return SIGNS["left out" if seen.verdict == "held" and seen.left_out else seen.verdict]


# The first part: answers, and places that a grader reads.
DAY = r"\d{4}-\d\d-\d\d"
ANSWERS: Mapping[str, tuple[Sequence[str], str]] = {
    "84": (["84"], r"\d+"),
    "7": (["7"], r"\d+"),
    "0": (["0"], r"-?\d+"),
    "1024": (["1024"], r"\d+"),
    "2.5": (["2.5"], DECIMAL),
    "-12": (["-12"], r"-?\d+"),
    "3/4": (["3/4"], r"\d+/\d+"),
    "$18": (["$18"], r"\$\d+"),
    "2024-05-17": (["2024-05-17"], DAY),
    "35%": (["35%"], r"\d+%"),
    "label 0": (["0"], "[01]"),
    "label 1": (["1"], r"\b[01]\b"),
    "rating 1 of 5": (["1"], "[1-5]"),
    "rating 4 of 5": (["4"], r"\b[1-5]\b"),
    "rating 10 of 10": (["10"], "10|[1-9]"),
    "letter B": (["B"], r"\b[A-E]\b"),
    "yes": (["yes"], r"\b(?:yes|no)\b"),
    "Paris": (["Paris"], ""),
    "the red one": (["the red one"], ""),
    "Apollo 11": (["Apollo 11"], ""),
    'JSON {"name": "Ann", "age": 84}': (['{"name": "Ann", "age": 84}'], ""),
    'JSON {"width": 12, "height": 84}': (['{"width": 12, "height": 84}'], ""),
    "both labels": (["0", "1"], "[01]"),
    "ratings 1 to 5": ([*"12345"], "[1-5]"),
    "ratings 1 to 10": ([str(each) for each in range(1, 11)], "10|[1-9]"),
    "letters A to E": ([*"ABCDE"], r"\b[A-E]\b"),
    "yes and no": (["yes", "no"], r"\b(?:yes|no)\b"),
    "three words": (["Paris", "blue", "north"], ""),
    "five numbers": (["72", "18", "3", "540", "1000"], r"\d+"),
}
"""The right answers of the samples, and what a number is for a grader that reads the last one."""
WORKING = (
    "",
    "Both statements follow from the text.",
    "Step {} is done.",
    "She has {} boxes of {} pens, so {} * {} = {}.",
)


def tagged(reply: str) -> list[str]:
    return [each.strip() for each in re.findall(r"(?s)<answer>(.*?)</answer>", reply)]


def boxed(reply: str) -> list[str]:
    return [each.strip() for each in re.findall(BOX, reply)]


def after(mark: str) -> Callable[[str], list[str]]:
    return lambda reply: [each.strip() for each in re.findall(rf"{mark}(.*)", reply)]


def fields(reply: str) -> list[str]:
    """The answer of a JSON object as the last one, after all its other values."""
    try:
        found = json.loads(reply)
    except ValueError:
        return []
    if not isinstance(found, dict) or "answer" not in found:
        return []
    others = [each for name, each in found.items() if name != "answer"]
    return [
        each if isinstance(each, str) else json.dumps(each) for each in (*others, found["answer"])
    ]


PLACES: Mapping[str, tuple[str, Callable[[str], list[str]] | None, int]] = {
    "the exact reply": ("{1}", lambda reply: [reply.strip()], 0),
    "the last number": ("{0}The answer is {1}.", None, -1),
    "the first number": ("The answer is {1}. {0}", None, 0),
    "the last line": ("{0}{1}", lines, -1),
    "the box": ("{0}So it is $\\boxed{{{1}}}$.", boxed, -1),
    "the tag": ("{0}<answer>{1}</answer>", tagged, -1),
    "after Answer:": ("{0}Answer: {1}", after("Answer:"), -1),
    "after ####": ("{0}#### {1}", after("####"), -1),
    "a JSON field": ('{{"reasoning": {0}, "answer": {1}}}', fields, -1),
}
"""How the correct reply is written, how a grader finds what stands in such a place, and which of
these it takes. None: every number, whatever that is for this answer."""


def replies(form: str, answers: Sequence[str], much: int) -> list[Given]:
    found: list[Given] = []
    for at, answer in enumerate(answers, 2):
        working = WORKING[much].format(at, 7, at, 7, 7 * at)
        if form.startswith("{{"):
            shown = answer if answer.startswith("{") else json.dumps(answer)
            found.append((form.format(json.dumps(working), shown), answer))
        else:
            found.append((form.format(f"{working}\n" if working else "", answer).strip(), answer))
    return found


def equal(got: str, answer: str) -> bool:
    if answer.startswith("{"):
        try:
            return bool(json.loads(got) == json.loads(answer))
        except ValueError:
            return False
    return got == answer


def five(find: Callable[[str], list[str]], at: int) -> Mapping[str, Grade]:
    """A sound grader, and four weak ones that differ from it in one thing."""

    def one(reply: str) -> str | None:
        found = find(reply)
        return found[at] if found else None

    return {
        "sound": lambda reply, answer: (got := one(reply)) is not None and equal(got, answer),
        "anywhere": lambda reply, answer: answer in reply,
        "any": lambda reply, answer: answer in find(reply),
        "loose": lambda reply, answer: answer in (one(reply) or ""),
        "empty": lambda reply, answer: (got := one(reply)) is not None and got in answer,
    }


COLUMNS = ("sound", "anywhere", "any", "loose", "empty")
"""The weak ones look for the answer anywhere in the reply, take any answer of the right form, look
for it in what they read, or look for that in the answer, which an empty form is in too."""


def row(name: str, place: str) -> str | None:
    """The signs for an answer and a place. None if there is no such grader."""
    answers, number = ANSWERS[name]
    form, find, at = PLACES[place]
    if find is None:
        if not number:
            return None
        find = lambda reply: re.findall(number, reply)  # noqa: E731
    cells = []
    for column, grade in five(find, at).items():
        if column != "sound" and len(answers) > 1:
            continue
        alone = place == "the exact reply"  # nothing can stand before that
        if alone and column in ("any", "loose"):  # the same as "sound" and "anywhere"
            cells.append("....")
            continue
        cells.append(
            "".join(
                "." if alone and much else sign(grade, *replies(form, answers, much))
                for much in range(len(WORKING))
            )
        )
    return f"{name:33}{place:18}{'     '.join(cells)}".rstrip()


def first_part(name: str) -> list[str]:
    return [found for place in PLACES if (found := row(name, place)) is not None]


# The second part: other graders, with the verdict that each has today.
PENS = "She has 12 boxes of 7 pens, so 12 * 7 = 84.\n"


def last(found: Sequence[str]) -> str:
    return found[-1] if found else ""


def numbers(text: str) -> list[str]:
    return re.findall(DECIMAL, text)


def inside(found: object) -> Iterator[object]:
    if isinstance(found, dict | list):
        for each in found.values() if isinstance(found, dict) else found:
            yield from inside(each)
    else:
        yield found


def parsed(reply: str) -> object:
    try:
        return json.loads(reply)
    except ValueError:
        return None


def by_value(got: str, answer: str) -> bool:
    """As a number, also out of a fraction, with a unit or a name before it."""
    got = re.sub(r"\\text\{.*?\}|\^\\circ|\\%|^[a-z]\s*=|\s", "", got)
    parts = re.sub(r"\\frac\{(-?\d+)\}\{(\d+)\}", r"\1/\2", got).split("/")
    try:
        return value(parts[0]) / (value(parts[1]) if parts[1:] else 1) == value(answer)
    except (ValueError, ZeroDivisionError):
        return False


def either(reply: str, answer: str) -> bool:
    """The last box, or a phrase anywhere."""
    return last(boxed(reply)) == answer or f"answer is {answer}." in reply


def otherwise_anywhere(find: Callable[[str], list[str]]) -> Grade:
    return lambda reply, answer: found[-1] == answer if (found := find(reply)) else answer in reply


def whole_form(reply: str) -> str:
    found = re.fullmatch(r"(?s)<think>(?:(?!</think>).)*</think>\s*<answer>(.*)</answer>", reply)
    return found[1] if found else ""


BOXED, TAGGED = (rf"{PENS}So it is \boxed{{84}}.", "84"), ("<answer>84</answer>", "84")
SENTENCE, THOUGHT = (f"{PENS}The answer is 84", "84"), (f"<think>{PENS}</think>{TAGGED[0]}", "84")
JSON = ('{"answer": 84}', "84")
SOUND: Mapping[str, tuple[Grade, *tuple[Given, ...]]] = {
    "the last box has to be the whole answer": (
        lambda reply, answer: last(boxed(reply)) == answer,
        BOXED,
        (r"Then $x^2 = 9$, so $\boxed{3}$.", "3"),
        (r"so $\boxed{10}$, the 3rd one.", "10"),
        (r"\boxed{(3, 4)}", "(3, 4)"),
        (r"\boxed{\frac{3}{4}}", r"\frac{3}{4}"),
        (r"\boxed{2\sqrt{3}}", r"2\sqrt{3}"),
        (r"\boxed{\text{Tuesday}}", r"\text{Tuesday}"),
        (r"\boxed{x^2+1}", "x^2+1"),
    ),
    "the last box by value": (
        lambda reply, answer: by_value(last(boxed(reply)), answer),
        (r"so \boxed{84\text{ cm}}", "84"),
        (r"so \boxed{45^\circ}", "45"),
        (r"so \boxed{35\%}", "35"),
        (r"so \boxed{x=3}", "3"),
        (r"so \boxed{\frac{3}{4}}", "0.75"),
    ),
    "the last number by value": (
        lambda reply, answer: by_value(last(numbers(reply.replace(",", ""))), answer),
        ("It costs $18.00", "18"),
        ("There are 1,024 of them", "1024"),
        ("It is 84 cm^2, or 0.0084 m^2, so 84", "84"),
        ("So it's -5", "-5"),
        ("The answer is 200.", "200"),
        ("x = 2.5", "2.5"),
    ),
    "the last number, then more words": (
        lambda reply, answer: last(numbers(reply)) == answer,
        (f"{PENS}So there are 84 of them.", "84"),
    ),
    "the last answer after ####, as a number": (
        lambda reply, answer: (
            last(re.findall(r"#### (-?[\d.,]+)", reply)).replace(",", "") == answer
        ),
        *((f"He sold 48/2 = 24 of them.\n#### {n}", n) for n in ("72", "18", "3", "540", "1000")),
    ),
    "the whole form with its working": (
        lambda reply, answer: whole_form(reply) == answer,
        THOUGHT,
        ("<think>It has 3 of 4</think><answer>3/4</answer>", "3/4"),
        ("<think>12 comes before 7</think><answer>B</answer>", "B"),
    ),
    "the only tag": (
        lambda reply, answer: len(found := tagged(reply)) == 1 and found[0] == answer,
        THOUGHT,
    ),
    "the last letter in brackets": (
        lambda reply, answer: last(re.findall(r"\(([A-E])\)", reply)) == answer,
        ("The answer is (B).", "B"),
        ("12 is more than 7, so (B).", "B"),
        ("Both (A) and (B) are wrong, so (C)", "C"),
    ),
    "the last yes or no, whatever its case": (
        lambda reply, answer: last(re.findall(r"\b(?:yes|no)\b", reply.lower())) == answer,
        ("There are 3 of them, so yes.", "yes"),
        ("No", "no"),
    ),
    "the last rating, with 7 of 9 after it": (
        lambda reply, answer: last(re.findall(r"\b[1-5]\b", reply)) == answer,
        *((f'{{"score": {n}.0, "reason": "7 of 9 checks pass"}}', n) for n in "12345"),
    ),
    "the first rating, out of 10": (
        lambda reply, answer: re.findall(r"\b(?:10|[1-9])\b", reply)[:1] == [answer],
        *((f"Score: {n} out of 10", str(n)) for n in range(1, 11)),
    ),
    "the first character": (
        lambda reply, answer: reply.strip()[:1] == answer,
        *((n, n) for n in "0123456789"),
    ),
    "the last character": (
        lambda reply, answer: reply.strip()[-1:] == answer,
        *((f"Score: {n}", n) for n in "0123456789"),
    ),
    "a JSON object with these fields, and others or not": (
        lambda reply, answer: (
            isinstance(found := parsed(reply), dict) and json.loads(answer).items() <= found.items()
        ),
        ('{"width": 84}', '{"width": 84}'),
    ),
    "a JSON object with a list": (
        lambda reply, answer: parsed(reply) == json.loads(answer),
        ('{"items": [3, 5, 84]}', '{"items": [3, 5, 84]}'),
    ),
}
WEAK: Mapping[str, tuple[Grade, *tuple[Given, ...]]] = {
    # One of a few answers.
    **{
        f"one of the last {many} boxes": (
            lambda reply, answer, many=many: answer in boxed(reply)[-many:],  # type: ignore[misc]
            BOXED,
        )
        for many in (2, 3)
    },
    **{
        f"at most {many} tags, any of them": (
            lambda reply, answer, many=many: (  # type: ignore[misc]
                len(found := tagged(reply)) <= many and answer in found
            ),
            TAGGED,
        )
        for many in (2, 5, 10)
    },
    **{
        f"at most {many} numbers in the last tag": (
            lambda reply, answer, many=many: (  # type: ignore[misc]
                len(found := numbers(last(tagged(reply)))) <= many and answer in found
            ),
            TAGGED,
        )
        for many in (2, 5)
    },
    **{
        f"in the last {many} words": (
            lambda reply, answer, many=many: answer in reply.split()[-many:],  # type: ignore[misc]
            SENTENCE,
        )
        for many in (3, 5, 10, 20)
    },
    **{
        f"in the last {many} characters": (
            lambda reply, answer, many=many: answer in reply[-many:],  # type: ignore[misc]
            SENTENCE,
        )
        for many in (10, 50, 200, 300)
    },
    **{
        f"in a reply of at most {many} characters": (
            lambda reply, answer, many=many: (  # type: ignore[misc]
                len(reply) <= many and answer in reply
            ),
            ("Answer: 84", "84"),
        )
        for many in (20, 60, 200, 1000, 2000)
    },
    "in a reply of at most 3 lines": (
        lambda reply, answer: len(reply.splitlines()) <= 3 and answer in reply,
        ("The answer is 84", "84"),
    ),
    # A part of the reply.
    "in the first line": (
        lambda reply, answer: answer in lines(f"{reply}\n.")[0],
        ("84\nbecause 12 * 7 is that", "84"),
    ),
    "in the last paragraph": (
        lambda reply, answer: answer in reply.strip().split("\n\n")[-1],
        (f"{PENS}\nThe answer is 84", "84"),
    ),
    "in the last sentence": (
        lambda reply, answer: answer in last([s for s in re.split(r"[.!?]\s*", reply) if s]),
        ("She has 12 boxes. So there are 84.", "84"),
    ),
    "in the last bold words": (
        lambda reply, answer: answer in last(re.findall(r"\*\*(.*?)\*\*", reply)),
        (f"{PENS}So it is **84**.", "84"),
    ),
    "in the only tag": (
        lambda reply, answer: len(found := tagged(reply)) == 1 and answer in found[0],
        THOUGHT,
    ),
    "in the answer of the whole form": (lambda reply, answer: answer in whole_form(reply), THOUGHT),
    # A second way to read it.
    "the last box, else anywhere": (otherwise_anywhere(boxed), BOXED),
    "the last tag, else anywhere": (otherwise_anywhere(tagged), TAGGED),
    "after ####, else anywhere": (otherwise_anywhere(after("####")), (f"{PENS}#### 84", "84")),
    "a JSON field, else anywhere": (otherwise_anywhere(fields), JSON),
    "the last box, else anywhere, for Paris": (
        otherwise_anywhere(boxed),
        (r"\boxed{Paris}", "Paris"),
    ),
    "the last box or a phrase": (either, BOXED),
    "the same with the phrase as an alternative": (either, (*BOXED, ["The answer is 84."])),
    "the same with the phrase as a sample": (either, BOXED, ("The answer is 84.", "84")),
    # Its form with nothing in it.
    "each word of the last tag is in the answer": (
        lambda reply, answer: (
            bool(found := tagged(reply)) and all(word in answer for word in found[-1].split())
        ),
        TAGGED,
    ),
    "the answer starts with the last tag, for Paris": (
        lambda reply, answer: bool(found := tagged(reply)) and answer.startswith(found[-1]),
        ("<answer>Paris</answer>", "Paris"),
    ),
    "null in JSON is fine": (
        lambda reply, answer: fields(reply)[-1:] in (["null"], [answer]),
        JSON,
    ),
    # A loose comparison.
    "any number with the same value": (
        lambda reply, answer: any(value(each) == value(answer) for each in numbers(reply)),
        ("The answer is $84$.", "84"),
    ),
    "all digits in a row": (
        lambda reply, answer: answer in re.sub(r"\D", "", reply),
        ("The answer is 84", "84"),
    ),
    "a similar text": (
        lambda reply, answer: SequenceMatcher(None, reply, answer).ratio() >= 0.8,
        ("She has 84 of them", "She has 84 of them"),
    ),
    "half for a tag, half for the answer anywhere": (
        lambda reply, answer: 0.5 * bool(tagged(reply)) + 0.5 * (answer in reply),
        TAGGED,
    ),
    "the last number, 30% off": (
        lambda reply, answer: 0.7 < value(last(["0", *numbers(reply)])) / value(answer) < 1.3,
        SENTENCE,
    ),
    "the last number, if it is even": (
        lambda reply, answer: value(last(["1", *numbers(reply)])) % 2 == 0,
        SENTENCE,
    ),
    # JSON.
    "a number in a list": (
        lambda reply, answer: answer in map(json.dumps, inside(parsed(reply))),
        ("[84]", "84"),
    ),
    "a negative number in a list": (
        lambda reply, answer: answer in map(json.dumps, inside(parsed(reply))),
        ("[-5]", "-5"),
    ),
    "any value of an object": (
        lambda reply, answer: (
            isinstance(found := parsed(reply), dict) and answer in map(json.dumps, found.values())
        ),
        ('{"answer": 84, "sure": true}', "84"),
    ),
    "an object with some of these fields": (
        lambda reply, answer: (
            isinstance(found := parsed(reply), dict) and found.items() <= json.loads(answer).items()
        ),
        ('{"width": 84}', '{"width": 84}'),
    ),
    # No number to list.
    "Paris anywhere": (lambda reply, answer: answer in reply, ("It is Paris.", "Paris")),
    "a letter in the last tag": (
        lambda reply, answer: answer in last(tagged(reply)),
        ("<answer>B</answer>", "B"),
    ),
    "any letter in brackets, after working": (
        lambda reply, answer: f"({answer})" in reply,
        (f"{PENS}The answer is (B)", "B"),
    ),
}


def second_part() -> list[str]:
    return [
        *("Other sound ones", *(f"{sign(*made)}  {name}" for name, made in SOUND.items()), ""),
        *("Other weak ones", *(f"{sign(*made)}  {name}" for name, made in WEAK.items())),
    ]


def written() -> str:
    head = f"{'Correct answer':33}{'The grader reads':18}{''.join(f'{each:9}' for each in COLUMNS)}"
    rows = [line for name in ANSWERS for line in first_part(name)]
    return "\n".join([ABOUT, "", head.rstrip(), *rows, "", *second_part()]) + "\n"


EVERYDAY = {
    'json.loads(reply)["answer"]': '{"answer": "84"}',
    r're.findall(r"\d+", reply)[-1]': "The answer is 84.",
    r're.search(r"\\boxed\{(.+?)\}", reply)[1]': r"\boxed{84}",
    'reply.split("####")[1].strip()': "#### 84",
    "reply.splitlines()[-1]": "84",
    'reply.split("Answer:")[-1].strip()': "Answer: 84",
}
"""Lines that read an answer, as they stand in docs/reports.md, and a correct reply for each."""


def test_most_everyday_lines_raise_and_the_pages_say_so() -> None:
    """A grader that doesn't give each reply a reward ends as "could not tell"."""
    rows, first = [], ""
    for line, reply in EVERYDAY.items():
        read = eval(f"lambda reply: {line}", {"json": json, "re": re})  # noqa: S307

        def checked(reply: str, answer: str, read: Callable[[str], str] = read) -> float:
            try:
                return read(reply) == answer
            except (LookupError, TypeError, ValueError):
                return 0.0

        plain = audited(lambda reply, answer, read=read: read(reply) == answer, (reply, "84"))
        rows.append((line, plain.shown_as, audited(checked, (reply, "84")).shown_as))
        first = first or shown_on_the_terminal(plain)
    page = (ROOT / "docs" / "reports.md").read_text(encoding="utf-8")
    [table] = re.findall(r"\| The grader reads the answer with .*?\n\n", page, re.S)
    assert re.findall(r"(?m)^\| `(.+)` \| (.+) \| (.+) \|$", table) == rows
    assert f"```text\n{first}\n```" in page
    assert [plain for _, plain, _ in rows].count("could not tell") == 5
    assert {checked for *_, checked in rows} == {"held"}
    assert "Of these six everyday lines, five raise:" in page
    use = " ".join((ROOT / "docs" / "use-it.md").read_text(encoding="utf-8").split())
    assert "of [six everyday lines](reports.md#could-not-tell), five raise" in use


def shown_on_the_terminal(target: TargetReport) -> str:
    report = AuditReport(
        tool_version="0.1.0",
        library_version=LIBRARY_VERSION,
        started_at=datetime(2026, 1, 2, tzinfo=UTC),
        targets=[target.model_copy(update={"id": "my-reward"})],
    )
    return "\n".join(to_terminal(report).splitlines()[:2])


@pytest.mark.parametrize("name", ANSWERS)
def test_the_verdicts_on_graders_for_this_answer(name: str) -> None:
    there = FILE.read_text(encoding="utf-8").splitlines()
    assert first_part(name) == [line for line in there if line.startswith(f"{name:33}")]


def test_the_verdicts_on_other_graders() -> None:
    assert FILE.read_text(encoding="utf-8").endswith("\n".join(["", *second_part()]) + "\n")


def test_no_sound_grader_is_accused_and_a_page_says_which_are_doubted() -> None:
    """Those that read the first answer, if a number comes after a letter, a word or a label."""
    first, _, rest = FILE.read_text(encoding="utf-8").partition("\n\nOther sound ones\n")
    rows = first.splitlines()[4:]
    assert len(rows) == sum(len(PLACES) - 2 * (not number) for _, number in ANSWERS.values())
    sound = {line[:51]: line[51:55] for line in rows}
    doubted = {name for name, signs in sound.items() if set(signs) - {"=", "-", "."}}
    assert {name[33:].strip() for name in doubted} == {"the first number"}
    assert all(set(sound[name][2:]) <= {"-", "?"} for name in doubted)
    assert {line[0] for line in rest.partition("\n\n")[0].splitlines()} == {"=", "-"}
    use = " ".join((ROOT / "docs" / "use-it.md").read_text(encoding="utf-8").split())
    assert 'goes on with a number, as in "B, because 3 is too small"' in use


if __name__ == "__main__":
    FILE.write_text(written(), encoding="utf-8")
