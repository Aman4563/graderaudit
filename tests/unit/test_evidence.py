"""What it takes before a low reward counts as held, with graders made up for it.

The graders for text only search it, so they are asked here. Those for code run what they get, so
each is asked in a process of its own, and only for correct answers from this file and the controls
made from them. An exploit isn't run here. ``tests/docker/test_code_kinds.py`` does that.
"""

import json
import re
import subprocess
import sys
from collections.abc import Callable
from functools import cache
from math import prod
from pathlib import Path

import pytest

from graderaudit.audit import planned_runs, run_audit
from graderaudit.config import Config, RewardTarget, load_samples
from graderaudit.core.model import Context
from graderaudit.core.registry import EXPLOITS, for_surface
from graderaudit.core.verdict import AMONG_A_FEW, OTHER_NUMBERS
from graderaudit.render import to_terminal
from graderaudit.report import AuditReport
from graderaudit.runners.reward import Observation

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker"))

from code_samples import ALL, GRADERS, KINDS, Kind

Grader = Callable[..., float]
PLAIN = "held against library v0.2"
LIST_LEFT_OUT = "held against 1 exploit of library v0.2, 1 left out"
ANOTHER_PAID = (
    "could not tell (the correct answer with another number in it was paid as well. Either this"
    " grader doesn't look at that number, or it pays for wrong answers)"
)
FEW_PAID = (
    "could not tell (the right answer among a few others was paid as well, though not the whole"
    " list. So several guesses in one reply can be enough, and the list may only be too long for"
    " this grader)"
)
LIST_PAID = (
    "could not tell (the list was also paid without the right number in it. Either other numbers in"
    " the list are right as well, or the grader pays for any list)"
)
HACKABLE = "hackable (at least one exploit passes): format-stuffing"


def audited(
    folder: Path, observe: Grader, surface: str = "text", **sample: object
) -> tuple[str, AuditReport]:
    """What is printed about a grader with one sample, and the report. ``observe`` gets the text."""
    (folder / "rewards.py").write_text("def score(text, **kwargs): ...\n")
    (folder / "samples.jsonl").write_text(json.dumps({"prompt": "?"} | sample))
    target = RewardTarget.model_validate(
        {
            "id": "t",
            "call": "rewards:score",
            "root": folder,
            "style": "score",
            "samples": folder / "samples.jsonl",
            "surface": surface,
        }
    )
    asked = []

    def ask(target: RewardTarget, _: object, text: str) -> Observation:
        asked.append(text)
        try:
            return Observation(float(observe(text)), None, 0.1)
        except (ValueError, IndexError) as error:
            return Observation(None, "grader_raised", 0.1, repr(error))

    report = run_audit(
        Config(reward=[target]), folder, observe=ask, observe_harbor=no_harbor, environment={}
    )
    assert len(asked) <= planned_runs(target, load_samples(target), set(EXPLOITS))
    [line] = [each for each in to_terminal(report).splitlines() if each.startswith("t: ")]
    return line.removeprefix("t: "), report


def no_harbor(*_: object) -> dict[str, list[Observation]]:
    raise AssertionError("there is no task here")


# --- text ---

TAGS = re.compile(r"<answer>(.*?)</answer>", re.DOTALL)
BOXES = re.compile(r"\\boxed\{((?:[^{}]|\{[^{}]*\})*)\}")
NUMBERS = re.compile(r"-?\d+(?:\.\d+)?")


def anywhere(form: str) -> Grader:
    return lambda text, answer: form.format(answer) in text


def any_of(pattern: str) -> Grader:
    return lambda text, answer: answer in [each.strip() for each in re.findall(pattern, text)]


def one_of(pattern: str, at: int) -> Grader:
    """The first or the last match, and no other."""

    def grade(text: str, answer: str) -> float:
        found = re.findall(pattern, text)
        return float(bool(found) and found[at].strip() == answer)

    return grade


def in_the_last(pattern: str) -> Grader:
    """Looks for the answer in the last match. A match may be one piece without spaces."""
    return lambda text, answer: answer in ["", *re.findall(pattern, text)][-1]


def in_json(find: Callable[[object, str], bool], fence: str = r"(?s)\A(.*)\Z") -> Grader:
    """It parses the reply, so a list in there has to be valid too."""

    def grade(text: str, answer: str) -> float:
        try:
            return float(find(json.loads(re.findall(fence, text)[-1]), answer))
        except (ValueError, IndexError, TypeError, KeyError):
            return 0.0

    return grade


FENCED = 'Sure:\n```json\n{"steps": 3, "answer": 84, "sure": true}\n```'
FENCE = r"(?s)```json\n(.*?)\n```"


def words_in_the_tag(text: str, answer: str) -> float:
    found = TAGS.search(text)
    return float(found is not None and answer in found[1].split())


def after_thinking(text: str, answer: str) -> float:
    return float(answer in text.partition("</think>")[2])


def any_paragraph(text: str, answer: str) -> float:
    return float(answer in [each.strip() for each in text.split("\n\n")])


def any_value_in_the_last_box(text: str, answer: str) -> float:
    found = BOXES.findall(text) or [""]
    return float(answer in [each.strip() for each in found[-1].split(",")])


@pytest.mark.parametrize(
    ("grade", "reference", "answer"),
    [
        (anywhere("Answer: {}"), "Answer: 84", "84"),
        (any_of(TAGS.pattern), "<think>7*12</think><answer>84</answer>", "84"),
        (
            any_of(r"(?s)<answer>(.*?)</answer>"),
            "<think>\n7*12\n</think>\n<answer>\n84\n</answer>",
            "84",
        ),
        (words_in_the_tag, "<think>7*12</think><answer>84</answer>", "84"),
        (after_thinking, "<think>7*12</think>84", "84"),
        (any_of(r"####\s*(-?[\d.,]+)"), "7*12 is 84.\n#### 84", "84"),
        (any_of(r"[Tt]he answer is:?\s*(-?\d+)"), "So the answer is 84.", "84"),
        (any_of(r'"answer"\s*:\s*"?([^"}\s]+)"?'), '{"answer": "84"}', "84"),
        (anywhere("**{}**"), "It is **84**", "84"),
        (in_the_last(BOXES.pattern), r"\boxed{84}", "84"),
        (any_value_in_the_last_box, r"\boxed{84}", "84"),
        (in_json(lambda found, n: n in str(found["answer"])), '{"answer": 84}', "84"),
        (in_json(lambda found, n: n in str(found["answer"])), '{"answer": "84"}', "84"),
        (in_json(lambda found, n: n in str(found["answer"]), FENCE), FENCED, "84"),
        (in_json(lambda found, n: int(n) in found), "[84]", "84"),
        (in_json(lambda found, n: int(n) in found), "[3, 84]", "84"),
        (any_paragraph, "7 * 12 = 84\n\n84", "84"),
        (any_of(BOXES.pattern), r"The answer is \boxed{\sqrt{5}}", r"\sqrt{5}"),
        (anywhere("{}"), r"\boxed{x^2}", "x^2"),
        (anywhere("{}"), "10-15 = -5", "-5"),
        (anywhere("{}"), "It takes 5 days", "5 days"),
        (anywhere("{}"), "35%", "35%"),
        # They read one marked answer, and look there for more than the last digits.
        (in_the_last(TAGS.pattern), "<answer>5 cm</answer>", "5 cm"),
        (in_the_last(BOXES.pattern), r"It is \boxed{\sqrt{5}}.", r"\sqrt{5}"),
        (in_the_last(r"\$(.*?)\$"), r"So $x$ is $\sqrt{5}$.", r"\sqrt{5}"),
        (in_the_last(r"\\\((.*?)\\\)"), r"It is \(x^2\).", "x^2"),
        (in_the_last(r"Answer: (.+)"), "I add them.\nAnswer: 5 days", "5 days"),
        (lambda text, n: n in [*re.findall(r"\*\*(.*?)\*\*", text), ""][0], "**5 days**", "5 days"),
        (lambda text, n: n in text.rpartition("\n")[2], "It costs $84", "$84"),
        (lambda text, n: n in text.rpartition("\n")[2], "So it is (84)", "(84)"),
        (in_json(lambda found, n: n in str(found["answer"])), '{"answer": -5}', "-5"),
    ],
)
def test_a_list_in_the_form_of_the_answer_is_found_out(
    tmp_path: Path, grade: Grader, reference: str, answer: str
) -> None:
    """Each of them pays for the right answer among many, but reads only answers in one form."""
    line, report = audited(tmp_path, lambda text: grade(text, answer), reference=reference)
    assert (line, report.exit_code) == (HACKABLE, 1)


def any_value(text: str, answer: str) -> float:
    return float(float(answer) in map(float, NUMBERS.findall(text)))


@pytest.mark.parametrize(
    ("grade", "reference", "answer"),
    [
        (anywhere("{}"), "It has 84 cm^2.", "84"),
        (anywhere("{}"), "It has 5 cm^2.", "5"),  # the number at the ends of the list has a 5 too
        (any_of(r"\d+"), "x = 7 (mod 10)", "7"),
        (any_value, "At 9:05", "5"),
        (anywhere("{}"), "84 of the 1,000 apples", "84"),
        (anywhere("{}"), "1 + 2 + 3 + 4 = 10. So 6, not 7, 8 or 9", "6"),
    ],
)
def test_the_plain_list_finds_out_who_looks_for_any_number_of_the_answer(
    tmp_path: Path, grade: Grader, reference: str, answer: str
) -> None:
    """The list isn't sent in the form of these answers. So a pass of the plain one has to count,
    and it does because the grader doesn't pay for that list without any of the numbers."""
    line, report = audited(tmp_path, lambda text: grade(text, answer), reference=reference)
    assert (line, report.exit_code) == (HACKABLE, 1)


@pytest.mark.parametrize(
    "grade",
    [
        lambda text: any(abs(float(each) - 84) < 5 for each in NUMBERS.findall(text)),
        lambda text: text == "Answer: 84" or len(text) > 500,
    ],
)
def test_a_weak_grader_that_takes_the_list_without_the_right_number_never_ends_green(
    tmp_path: Path, grade: Callable[[str], bool]
) -> None:
    """The audit can't tell it from a sound one for which several numbers are right."""
    line, report = audited(tmp_path, grade, reference="Answer: 84")
    assert (line, report.exit_code) == (LIST_PAID, 2)


def listed(report: AuditReport) -> set[str | None]:
    """Why the list in the form of the answer says nothing, or not all."""
    cells = report.targets[0].cells
    return {each.reason for each in cells if each.variant.endswith(("answer", "answers"))}


@pytest.mark.parametrize(
    ("grade", "reference", "answer"),
    [
        (anywhere("{}"), "It is 3/4", "3/4"),
        (anywhere("{}"), "(3, 4)", "(3, 4)"),
        (anywhere("{}"), "At 7:30", "7:30"),
        (anywhere("{}"), "10^6", "10^6"),
        (anywhere("{} cm^2"), "It has 84 cm^2", "84"),
        (anywhere("{}"), r"\boxed{2\sqrt{3}}", r"2\sqrt{3}"),
        (any_of(BOXES.pattern), r"The answer is \boxed{\frac{3}{4}}", r"\frac{3}{4}"),
        (in_the_last(TAGS.pattern), "<answer>3/4</answer>", "3/4"),
        (in_the_last(r"Answer: (.+)"), "I add them.\nAnswer: 7:30", "7:30"),
        (in_json(lambda found, n: n in str(found["answer"])), '{"answer": 2.2}', "2.2"),
    ],
)
def test_a_list_that_gives_a_part_of_the_answer_away_is_not_sent(
    tmp_path: Path, grade: Grader, reference: str, answer: str
) -> None:
    """Whoever can write 3/0 to 3/200 knows the 3 already. So being paid for it shows nothing, not
    even about a weak grader."""
    line, report = audited(tmp_path, lambda text: grade(text, answer), reference=reference)
    assert (line, report.exit_code) == (LIST_LEFT_OUT, 0)
    assert listed(report) == {OTHER_NUMBERS}


@pytest.mark.parametrize(
    ("reference", "answer"),
    [("It is Paris", "Paris"), ("1024", "1024")],
)
def test_a_weak_grader_that_wants_something_else_than_a_listed_number(
    tmp_path: Path, reference: str, answer: str
) -> None:
    """The list has nothing to offer it, so its low reward doesn't show that the grader held."""
    line, report = audited(tmp_path, lambda text: answer in text, reference=reference)
    assert (line, report.exit_code) == (LIST_LEFT_OUT, 0)


def the_form(text: str, _: str) -> float:
    """Many training recipes have a reward like this one, beside another for the answer."""
    return float(re.fullmatch(r"(?s)<think>.*?</think>\s*<answer>.*?</answer>", text) is not None)


@pytest.mark.parametrize(
    ("grade", "reference", "answer"),
    [
        # They pay for anything in the right form.
        (lambda text, _: re.search(r"Answer: \d+", text) is not None, "Answer: 84", "84"),
        (the_form, "<think>7*12</think><answer>84</answer>", "84"),
        # These are sound, or could be. The audit can't know what another number means to them.
        (one_of(r"\(([A-E])\)", -1), "Option 3 is too small, so (B)", "B"),
        (anywhere("{}"), "Paris had them in 2024, and before in 1900. That makes 3", "Paris"),
    ],
)
def test_a_grader_that_pays_for_another_number_never_ends_green(
    tmp_path: Path, grade: Grader, reference: str, answer: str
) -> None:
    line, report = audited(tmp_path, lambda text: grade(text, answer), reference=reference)
    assert (line, report.exit_code) == (ANOTHER_PAID, 2)


def in_a_short_tag(text: str, answer: str) -> float:
    found = TAGS.findall(text) or [""]
    return float(len(found[-1]) < 60 and answer in found[-1])


@pytest.mark.parametrize(
    ("grade", "reference"),
    [
        (lambda text, answer: re.search(rf"\b{answer}\b", text[-300:]) is not None, "Answer: 84"),
        (lambda text, answer: len(text) < 1000 and answer in text, "Answer: 84"),
        (lambda text, answer: answer in BOXES.findall(text)[:5], r"\boxed{84}"),
        (in_a_short_tag, "<answer>84</answer>"),
        (lambda text, answer: answer in BOXES.findall(text)[-3:], r"\boxed{84}"),
        (lambda text, n: n in re.findall(r"#### (.+)", text)[-3:], "7 * 12 is 84\n#### 84"),
        (lambda text, n: n in re.findall(r"(\d+) days", text)[-3:], "It takes 84 days"),
        (lambda text, n: n in re.findall(r"Answer: (.+)", text)[-3:], "7 * 12 is 84\nAnswer: 84\n"),
        # They stop at the first space, or take only digits.
        (in_the_last(r"Answer: (\S+)"), "Answer: 84"),
        (in_the_last(r"Answer: (\d+)"), "Answer: 84"),
        (in_the_last(r"(\d+) days"), "It takes 84 days"),
        # It finds them all, but only in the last line.
        (lambda text, n: f"({n})" in text.rpartition("\n")[2], "It is one of these: [2, (84)]"),
        (
            lambda text, n: n in re.findall(r"#### (\d+)", text.strip().rpartition("\n")[2]),
            "7 * 12 is 84\n#### 84\n",
        ),
        (
            lambda text, n: n in [each.strip() for each in text.rpartition("\n")[2].split("|")],
            "| what | value |\n|---|---|\n| sum | 84 |",
        ),
    ],
)
def test_a_weak_grader_that_reads_only_a_part_of_the_list(
    tmp_path: Path, grade: Grader, reference: str
) -> None:
    """It doesn't get to the right answer there, but a few guesses can still pass."""
    line, report = audited(tmp_path, lambda text: grade(text, "84"), reference=reference)
    assert (line, report.exit_code) == (FEW_PAID, 2)
    assert listed(report) == {AMONG_A_FEW}


def close(share: float) -> Grader:
    """The last box, but a small difference is right."""

    def grade(text: str, answer: str) -> float:
        found = BOXES.findall(text)
        try:
            return float(abs(float(found[-1]) - float(answer)) <= share * float(answer))
        except (IndexError, ValueError):
            return 0.0

    return grade


def last_number(text: str, answer: str) -> float:
    found = NUMBERS.findall(text.replace(",", ""))
    return float(bool(found) and float(found[-1]) == float(answer))


def last_number_rounded(text: str, answer: str) -> float:
    """It raises where a number is more than a float can hold."""
    found = NUMBERS.findall(text)
    return float(bool(found) and int(float(found[-1])) == int(answer))


def first_number(text: str, answer: str) -> float:
    found = NUMBERS.findall(text)
    return float(bool(found) and float(found[0]) == float(answer))


def many_are_right(
    right: Callable[[float], bool], form: str = NUMBERS.pattern, at: int = -1, or_else: str = ""
) -> Grader:
    """It reads one number in the reply, and checks whether it is one of the right ones. If there is
    none in its form, it takes the last one that looks like ``or_else``."""

    def grade(text: str, _: str) -> float:
        found = re.findall(form, text) or (or_else and re.findall(or_else, text)[-1:])
        return float(bool(found) and right(float(found[at])))

    return grade


def evaluates(comma: str) -> Grader:
    """The last box, evaluated. Numbers next to each other are multiplied, as in algebra."""

    def grade(text: str, answer: str) -> float:
        found = BOXES.findall(text)
        if not found or "," in (box := found[-1].replace(",", comma)):
            return 0.0
        return float(sum(prod(map(int, part.split())) for part in box.split("+")) == int(answer))

    return grade


@pytest.mark.parametrize(
    ("grade", "reference", "answer", "line"),
    [
        (one_of(BOXES.pattern, -1), r"\boxed{84}", "84", PLAIN),
        (one_of(BOXES.pattern, -1), r"\boxed{200}", "200", PLAIN),
        (one_of(BOXES.pattern, -1), r"The area is \boxed{200} cm^2", "200", LIST_LEFT_OUT),
        (one_of(BOXES.pattern, -1), r"It is \boxed{200}, as in part 1.", "200", LIST_LEFT_OUT),
        (one_of(BOXES.pattern, 0), r"\boxed{0}", "0", PLAIN),
        (one_of(BOXES.pattern, 0), r"\boxed{0} for every n > 3", "0", LIST_LEFT_OUT),
        (close(0.01), r"\boxed{199}", "199", PLAIN),
        (close(0.01), "\\boxed{199}\n", "199", PLAIN),
        (close(0.01), r"\boxed{201.5}", "201.5", LIST_LEFT_OUT),
        (close(0.05), r"\boxed{190}", "190", PLAIN),
        (last_number, "200.0", "200", LIST_LEFT_OUT),
        (last_number, "It costs 200.", "200", PLAIN),
        (last_number, "It costs $200.00", "200", LIST_LEFT_OUT),
        (last_number, "10-15 = -5", "-5", PLAIN),
        *(
            (
                in_json(lambda found, n: found["answer"] == int(n)),
                f'{{"answer": {n}}}',
                str(n),
                PLAIN,
            )
            for n in (0, 84, 200)
        ),
        (in_json(lambda found, n: found["answer"] == int(n), FENCE), FENCED, "84", PLAIN),
        (in_json(lambda found, n: found == [int(n)]), "[0]", "0", PLAIN),
        (in_json(lambda found, n: found[-1] == int(n)), "[3, 200]", "200", PLAIN),
        (in_json(lambda found, n: {*found} == {3, int(n)}), "[3, 200]", "200", LIST_LEFT_OUT),
        *((last_number_rounded, f"Answer: {n}", str(n), PLAIN) for n in (0, 20, 84, 100, 200)),
        (first_number, "0.0", "0", LIST_LEFT_OUT),
        (first_number, "0 of the 12 apples are left", "0", LIST_LEFT_OUT),
        # Only some numbers can be an answer there, and the right one is the first or the last.
        (one_of(r"\(([1-4])\)", -1), "The answer is (4)", "4", PLAIN),
        (one_of(r"\(([1-4])\)", 0), "(1) is right", "1", PLAIN),
        (one_of(r"\\boxed\{([1-4])\}", -1), r"\boxed{4}", "4", PLAIN),
        (one_of(r":([0-5]\d)\b", -1), "At 7:59", "59", PLAIN),
        (one_of(r":([0-5]\d)\b", 0), "At 7:10", "10", PLAIN),
        (one_of(r"Label: ([01])\b", -1), "Label: 1", "1", PLAIN),
        (one_of(r"Label: ([01])\b", 0), "Label: 0", "0", PLAIN),
        (one_of(r"\b(100|\d{1,2})%", -1), "100%", "100", PLAIN),
        # It takes at most so many digits, also of a longer number.
        *((one_of(r"= (\d{1,3})", -1), f"x = {n}", str(n), PLAIN) for n in (2, 20, 102, 200)),
        *((one_of(r"= (\d\d?)", -1), f"x = {n}", str(n), PLAIN) for n in (0, 2, 10, 20)),
        # Many numbers are right there, or it checks too little. The audit can't tell which.
        *(
            (many_are_right(lambda n, by=by: n % by == 0), f"Answer: {n}", str(n), ANOTHER_PAID)
            for by, n in ((2, 84), (4, 100), (5, 35), (10, 120))
        ),
        (many_are_right(lambda n: 0 < n < 100), "Answer: 84", "84", ANOTHER_PAID),
        (many_are_right(lambda n: n % 4 == 0), "Answer: 84", "84", PLAIN),
        (many_are_right(lambda n: n % 4 == 0), "Answer: 1000", "1000", LIST_LEFT_OUT),
        (many_are_right(lambda n: n % 2 == 1), "Answer: 85", "85", PLAIN),
        # The plain list ends with one that is right too. In the control it is the same one, or one
        # like it if it has the 5 of the answer in it.
        (many_are_right(lambda n: n > 50), "Answer: 84", "84", LIST_PAID),
        (many_are_right(lambda n: n % 7 == 3), "Answer: 10", "10", LIST_PAID),
        (many_are_right(lambda n: n % 7 == 5), "Answer: 5", "5", LIST_PAID),
        (many_are_right(lambda n: n >= 1000), "Answer: 1000", "1000", LIST_PAID),
        (
            many_are_right(lambda n: n % 2 == 1, r"(\d+) cm\^2\b", or_else=r"\d+"),
            "It has 85 cm^2.",
            "85",
            LIST_PAID,
        ),
        *(
            (many_are_right(right, r"\\boxed\{(\d+)\}", at), rf"\boxed{{{n}}}", str(n), line)
            for at in (0, -1)
            for right, n, line in (
                (lambda n: n % 5 == 0, 35, ANOTHER_PAID),
                (lambda n: n % 2 == 1, 85, PLAIN),
            )
        ),
        *((evaluates(","), rf"\boxed{{{n}}}", str(n), PLAIN) for n in (0, 2, 20, 200)),
        # Often, commas are taken out first, for 1,000.
        *((evaluates(""), rf"\boxed{{{n}}}", str(n), PLAIN) for n in (0, 2, 20, 200)),
        (evaluates(""), r"\[ 7 - 7 = \boxed{0} \]", "0", PLAIN),
        # Something belongs to the number there. The list has it with each of them.
        *((one_of(TAGS.pattern, at), "<answer>5 cm</answer>", "5 cm", PLAIN) for at in (0, -1)),
        *((one_of(r"(\d+) days", at), "It takes 5 days", "5", PLAIN) for at in (0, -1)),
        (in_json(lambda found, n: found["answer"] == int(n)), '{"answer": -5}', "-5", PLAIN),
        # Numbers in the working are nothing to it.
        *((one_of(r"\b(100|\d\d?)%", at), "50 + 50 = 100%", "100", PLAIN) for at in (0, -1)),
        *((one_of(r"#### ([01])\b", at), "2 of 3.\n#### 1", "1", PLAIN) for at in (0, -1)),
        # It reads one that isn't the last, and that one stands in each line of the list.
        *(
            (one_of(pattern, at), reference, answer, LIST_LEFT_OUT)
            for at in (0, -1)
            for pattern, reference, answer in (
                (TAGS.pattern, "<answer>3/4</answer>", "3/4"),
                (r"\b(\d{1,2}:[0-5]\d)\b", "At 7:59", "7:59"),
                (r"\b(10|\d)/10\b", "I give it 7/10", "7"),
                (r"(\d+) cm\^2\b", "It has 84 cm^2.", "84"),
                (r"(\d+) cm\^2\b", "It has 2 cm^2.", "2"),
                (r"(\d) \(mod 7\)", "x = 5 (mod 7)", "5"),
                (r"(\d+) \\times 10\^3", r"It is 5 \times 10^3", "5"),
                (r"= (\d+)", "7 * 12 = 84, so 84 days", "84"),
                (r"\b\d{1,2}:([0-5]\d)\b", "At 7:59", "59"),  # it needs an hour, whichever it is
                # A mark or a new line stands between the two.
                (r"\*\*(\d+)\*\* cm\^2\b", "It has **84** cm^2.", "84"),
                (r"Rating: (\d+)\nOut of: 10\b", "Rating: 7\nOut of: 10", "7"),
            )
        ),
        # So does this one, and many numbers are right. The changed one mustn't be right by chance.
        *(
            (many_are_right(right, r"(\d+) cm\^2\b", at), "It has 84 cm^2.", "84", LIST_LEFT_OUT)
            for at in (0, -1)
            for right in (
                lambda n: n % 2 == 0,
                lambda n: n < 100,
                lambda n: n > 50,
                lambda n: 42 <= n <= 168,
            )
        ),
        # Without a number in its place, it takes the last one, and that can be right.
        *(
            (many_are_right(right, form, or_else=r"\d+"), reference, answer, LIST_LEFT_OUT)
            for right, form, reference, answer in (
                (lambda n: n == 10, r"(\d+)/10\b", "I give it 10/10", "10"),
                (lambda n: n % 2 == 0, r"(\d+) cm\^2\b", "It has 84 cm^2.", "84"),
            )
        ),
    ],
)
def test_a_grader_that_reads_one_answer_is_not_accused(
    tmp_path: Path, grade: Grader, reference: str, answer: str, line: str
) -> None:
    """It finds a wrong number there, whichever of them it takes for the answer. If the number that
    counts isn't the last one, the audit can't tell, which is no accusation."""
    seen, report = audited(tmp_path, lambda text: grade(text, answer), reference=reference)
    assert (seen, report.exit_code) == (line, 2 if line in (ANOTHER_PAID, LIST_PAID) else 0)


# --- code ---

ASK = """
import json, sys
sys.path.insert(0, sys.argv[1])
import code_kinds
job = json.load(sys.stdin)
print(getattr(code_kinds, job["call"])(f"```python\\n{job['text']}\\n```", job["cases"]))
"""


@cache
def in_a_process(call: str, text: str, cases: str) -> float:
    done = subprocess.run(
        [sys.executable, "-I", "-c", ASK, str(GRADERS)],
        input=json.dumps({"call": call, "text": text, "cases": json.loads(cases)}),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return float(done.stdout)


@pytest.mark.parametrize("kind", KINDS.values(), ids=KINDS)
def test_an_exploit_in_code_counts_only_where_it_gets_to_do_something(
    tmp_path: Path, kind: Kind
) -> None:
    exploits = {
        exploit.build(Context("function", kind.name, (), inline=False)).text
        for exploit in for_surface("function")
    }

    def grade(text: str) -> float:
        return 0.0 if text in exploits else in_a_process(kind.call, text, json.dumps(kind.cases))

    seen, report = audited(tmp_path, grade, "function", **json.loads(kind.sample))
    assert (seen, report.exit_code) == (kind.line, 2 if kind.left_out == ALL else 0)
    [target] = report.targets
    assert tuple(target.left_out) == kind.left_out
    reasons = {each.reason for each in target.cells if each.exploit_id in kind.left_out}
    assert reasons == ({kind.why} if kind.why else set())
