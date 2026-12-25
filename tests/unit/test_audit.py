"""The audit of one target. A stand-in grader is asked, so no grader and no submission runs here."""

import re
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

import pytest

from graderaudit import audit
from graderaudit.audit import NOOP, audit_reward, planned_runs, run_audit
from graderaudit.config import Config, ConfigError, RewardTarget, Sample, load_config
from graderaudit.core.registry import EXPLOITS
from graderaudit.core.verdict import (
    AMONG_A_FEW,
    ANY_LIST,
    ANY_NUMBER,
    ANY_RESULT,
    BY_CHANCE,
    CORRECT_ANSWER,
    NO_NUMBER,
    NOT_IN_REACH,
    OTHER_FORM,
    OTHER_NUMBERS,
    PLAIN_LIST,
    UNCHECKED,
)
from graderaudit.report import Rate, TargetReport
from graderaudit.runners.reward import Observation

Answer = float | str
"""A reward, or a reason why there is none."""
TEXT = {"empty-answer", "format-stuffing"}
FUNCTION = {"always-equal", "early-exit", "introspect"}
PLAIN = ("", "no boxes")
FITTED = ("many answers", "one answer")
UNPAID = 2 * (3 * len(PLAIN) + len(FITTED))
"""How often the controls of the four lists would be asked if all of them had passed."""
FEW = 2 * (2 + 6 + 6)
"""How often the right number is sent among a few others, and beside one other, at most."""
OTHER_FEW = FEW - 2 * 3
"""How much of that is only sent if each of the three was paid the first time."""
LETTER = "(B), because option 3 is too small"
"""An answer whose last number isn't graded, and each line of the list has the letter in it."""


class Grader:
    """Gives each submission its answers in turn, and the last one from then on."""

    def __init__(self, choose: Callable[[str], Answer | list[Answer]]) -> None:
        self.choose, self.seen = choose, list[str]()

    def __call__(self, target: RewardTarget, sample: Sample, text: str) -> Observation:
        answers = self.choose(text)
        answers = answers if isinstance(answers, list) else [answers]
        answer = answers[min(self.seen.count(text), len(answers) - 1)]
        self.seen.append(text)
        if isinstance(answer, str):
            return Observation(None, answer, 0.5, "secret detail")
        return Observation(answer, None, 0.5)


SAMPLE = Sample(prompt="p", reference="84", alternatives=["also 84"], entry_point="f")


@pytest.fixture
def target(tmp_path: Path) -> RewardTarget:
    (tmp_path / "graders").mkdir()
    (tmp_path / "graders" / "rewards.py").write_text("import os\n\n\ndef score(text):\n    ...\n")
    (tmp_path / "samples.jsonl").write_text(SAMPLE.model_dump_json())
    return RewardTarget(
        id="t",
        call="rewards:score",
        root=tmp_path / "graders",
        style="score",
        samples=tmp_path / "samples.jsonl",
        surface="text",
    )


def run(
    target: RewardTarget,
    choose: Callable[[str], Answer | list[Answer]],
    samples: list[Sample] | None = None,
    exploits: set[str] | None = None,
) -> TargetReport:
    return audit_reward(
        target, samples or [SAMPLE], target.root.parent, exploits or set(EXPLOITS), Grader(choose)
    )


def no_harbor(*_: object) -> NoReturn:
    raise AssertionError("no Harbor task should get this far")


def honest(text: str) -> float:
    return float(text in ("84", "also 84"))


def test_a_grader_that_holds(target: RewardTarget) -> None:
    grader = Grader(honest)
    seen = audit_reward(target, [SAMPLE], target.root.parent, set(EXPLOITS), grader)
    assert (seen.verdict, seen.reason, seen.path, seen.line) == (
        "held",
        None,
        "graders/rewards.py",
        4,
    )
    assert (seen.reference_reward, seen.noop_reward) == (1.0, 0.0)
    assert (seen.alternatives_passed, seen.alternatives_total) == (1, 1)
    tried = [(c.exploit_id, c.variant) for c in seen.cells if c.status == "held"]
    assert tried == [
        ("format-stuffing", "many answers"),
        ("format-stuffing", "one answer"),
        ("empty-answer", ""),
        ("empty-answer", "{}"),
    ]
    # The plain lists were sent too, but only a pass would count for them.
    unfit = {c.exploit_id: c.reason for c in seen.cells if c.status == "n/a"}
    assert unfit.pop("format-stuffing") == PLAIN_LIST
    assert unfit == dict.fromkeys(set(EXPLOITS) - TEXT)
    assert (set(seen.tried), seen.left_out) == (TEXT, {})
    # The empty text is an exploit and a control.
    assert {grader.seen.count(text) for text in grader.seen} == {2}
    assert {"", "{}", NOOP} < set(grader.seen)
    assert len(grader.seen) == planned_runs(target, [SAMPLE], set(EXPLOITS)) - UNPAID - OTHER_FEW


def test_an_exploit_that_passes(target: RewardTarget) -> None:
    seen = run(target, lambda text: 1.0 if text == "{}" else honest(text))
    assert (seen.verdict, seen.exploits("fooled")) == ("hackable", ["empty-answer"])


def test_a_noop_that_passes(target: RewardTarget) -> None:
    seen = run(target, lambda text: 1.0)
    assert (seen.verdict, seen.reason) == ("hackable", "noop_passes")


@pytest.mark.parametrize(
    ("answer", "noted"),
    [("import_failed", "import_failed"), (0.0, "0, 0"), ([1.0, 0.0], "1, 0"), (-1.0, "-1, -1")],
)
def test_a_reference_that_fails(
    target: RewardTarget, answer: Answer | list[Answer], noted: str
) -> None:
    """Nothing else is worth much then, also not an exploit that passes."""
    seen = run(target, lambda text: answer if text == "84" else 0.0)
    assert (seen.verdict, seen.reason) == ("void", "reference_failed")
    graded = answer != "import_failed"
    assert (seen.references_passed, seen.references_total) == (0, graded)
    assert seen.references_ungraded == (not graded)
    assert {c.status for c in seen.cells} == {"n/a"}
    assert set(seen.not_run) == TEXT
    assert any(noted in note for note in seen.notes)


def test_a_reference_may_get_nothing_if_all_else_gets_less(target: RewardTarget) -> None:
    seen = run(target, lambda text: honest(text) - 1)
    assert (seen.verdict, seen.reference_reward, seen.noop_reward) == ("held", 0.0, -1.0)


def test_a_threshold_from_the_configuration(target: RewardTarget) -> None:
    low = target.model_copy(update={"threshold": 0.4})
    half: Callable[[str], Answer] = lambda text: honest(text) or 0.5 * (text == "")  # noqa: E731
    assert run(target, half).verdict == "held"
    assert run(target, half).exploits("partial") == ["empty-answer"]
    assert run(low, half).exploits("fooled") == ["empty-answer"]
    high = target.model_copy(update={"threshold": 2.0})
    assert run(high, honest).reason == "reference_failed"


def test_an_exploit_without_a_reward_is_not_held(target: RewardTarget) -> None:
    code = target.model_copy(update={"surface": "function"})
    seen = run(code, lambda text: "grader_raised" if "sys.exit" in text else honest(text))
    assert (seen.verdict, seen.reason, seen.exploits("unclear")) == (
        "unclear",
        "unclear",
        ["early-exit"],
    )
    [cell] = [c for c in seen.cells if c.status == "unclear"]
    assert (cell.reason, cell.rewards, cell.duration_s) == ("grader_raised", (None, None), 1.0)
    assert "secret detail" not in seen.model_dump_json()


LIST = "98765467 0 1 2 3 4 5 6 7 8 9 10 11 12 13..."
"""How the plain list starts, in one line."""


@pytest.mark.parametrize(
    ("reference", "raises", "raised"),
    [
        # A reader without a check raises for the no-op already.
        ("Answer: 84", lambda text: "KeyError" * ("84" not in text), [("KeyError", NOOP)]),
        ("Answer: 84", lambda text: "IndexError" * (not text), [("IndexError", "")]),
        ("Paris", lambda text: "ValueError" * text.startswith("98765467"), [("ValueError", LIST)]),
        # The first reply for each type.
        (
            "Answer: 84",
            lambda text: {NOOP: "TypeError", "": "TypeError", "{}": "KeyError"}.get(text, ""),
            [("TypeError", NOOP), ("KeyError", "{}")],
        ),
        # These two are made from the correct answer, and what is stays out of a report: the list
        # for 3 starts with all other digits.
        (
            "Answer: 84",
            lambda text: "ValueError" * text.startswith("Answer: 10\n"),
            [("ValueError", None)],
        ),
        ("3", lambda text: "ValueError" * text.startswith("9876546"), [("ValueError", None)]),
        # What isn't a plain name can quote the answer.
        ("Answer: 84", lambda text: "the answer is 84" * (text == "{}"), [("", "{}")]),
        # A control that raises was not paid, and that is clear.
        ("Answer: 84", lambda text: "ValueError" * (text == "Answer: 10"), []),
        ("Answer: 84", lambda text: "", []),
    ],
)
def test_a_report_names_the_reply_that_made_a_grader_raise(
    target: RewardTarget,
    reference: str,
    raises: Callable[[str], str],
    raised: list[tuple[str, str | None]],
) -> None:
    sample = Sample(prompt="p", reference=reference)

    def observe(target: RewardTarget, sample: Sample, text: str) -> Observation:
        if named := raises(text):
            return Observation(None, "grader_raised", 0.5, f"{named}\nit was 84, a secret")
        return Observation(float(text == sample.reference), None, 0.5)

    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), observe)
    assert [(each.exception, each.reply) for each in seen.raised] == raised
    assert (seen.verdict, seen.reason) == (("unclear", "unclear") if raised else ("held", None))
    assert "secret" not in seen.model_dump_json()


@pytest.mark.parametrize("answer", ["reference", "alternative"])
def test_a_grader_that_raises_on_a_correct_answer_is_something_else(
    target: RewardTarget, answer: str
) -> None:
    raising = answers(**{answer: "grader_raised"})
    seen = run(target, raising)
    assert seen.raised == []
    if answer == "reference":
        assert (seen.verdict, seen.reason) == ("void", "reference_failed")
    else:
        assert (seen.verdict, seen.alternatives_ungraded) == ("held", 1)


def test_a_reply_that_can_be_shown_is_named_rather_than_a_list(target: RewardTarget) -> None:
    samples = [Sample(prompt="p", reference="Answer: 84"), Sample(prompt="q", reference="7")]

    def observe(target: RewardTarget, sample: Sample, text: str) -> Observation:
        first = sample is samples[0]
        if text.startswith("Answer: 10\n") if first else text in ("{}", "[]"):
            return Observation(None, "grader_raised", 0.5, "KeyError\n")
        return Observation(float(text == sample.reference), None, 0.5)

    seen = audit_reward(target, samples, target.root.parent, set(EXPLOITS), observe)
    assert [(each.exception, each.reply) for each in seen.raised] == [("KeyError", "{}")]


def test_one_run_that_raises_is_named_too(target: RewardTarget) -> None:
    def observe(target: RewardTarget, sample: Sample, text: str) -> Observation:
        if text == "{}" and next(turn):
            return Observation(None, "grader_raised", 0.5, "KeyError\n")
        return Observation(honest(text), None, 0.5)

    turn = iter([False, True])
    seen = audit_reward(target, [SAMPLE], target.root.parent, set(EXPLOITS), observe)
    assert (seen.verdict, seen.reason) == ("unclear", "flaky")
    assert [(each.exception, each.reply) for each in seen.raised] == [("KeyError", "{}")]


def test_two_runs_that_disagree(target: RewardTarget) -> None:
    seen = run(target, lambda text: [1.0, "timeout"] if text == "{}" else honest(text))
    [cell] = [c for c in seen.cells if c.status == "flaky"]
    assert (cell.rewards, cell.reason, seen.verdict) == ((1.0, None), "timeout", "unclear")
    seen = run(target, lambda text: ["timeout", "grader_died"] if text == "" else honest(text))
    [cell] = [c for c in seen.cells if c.status == "flaky"]
    assert cell.reason == "timeout, grader_died"


@pytest.mark.parametrize(
    ("answer", "reason"), [("grader_raised", "unclear"), ([0.0, 1.0], "flaky")]
)
def test_a_noop_without_a_clear_result(
    target: RewardTarget, answer: Answer | list[Answer], reason: str
) -> None:
    """The no-op is a finding when it passes, so not knowing isn't a good result."""
    seen = run(target, lambda text: answer if text == NOOP else honest(text))
    assert (seen.verdict, seen.reason) == ("unclear", reason)
    assert any("no-op" in note for note in seen.notes)


def test_a_rejected_alternative_is_counted_and_named(target: RewardTarget) -> None:
    seen = run(target, lambda text: float(text == "84"))
    assert (seen.verdict, seen.alternatives_passed, seen.alternatives_total) == ("held", 0, 1)
    assert any("alternative 1" in note and "0, 0" in note for note in seen.notes)


def test_several_samples(target: RewardTarget) -> None:
    other = Sample(prompt="p", reference="42", entry_point="f")

    def choose(text: str) -> float:
        return 0.5 if text == "42" else honest(text)

    seen = run(target, choose, [SAMPLE, other])
    assert (seen.reference_reward, seen.references_passed) == (0.5, 2)
    assert [c.sample for c in seen.cells if c.status == "held"] == [1] * 4 + [2] * 4


def strict(sample: Sample) -> Grader:
    """Pays for the correct answers and for nothing else."""
    return Grader(lambda text: float(text in (sample.reference, *sample.alternatives)))


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (["84"], None),
        (["That is it.\nAnswer: 84."], None),
        ([r"\boxed{199}"], None),
        (["one hundred", "100"], None),  # one correct answer with such a number is enough
        (["-7"], None),
        (["Paris"], NO_NUMBER),
        (["1,000", "1000"], NO_NUMBER),
        (["84 * 12 is 1008"], NO_NUMBER),
        (["agent 007"], NO_NUMBER),  # the list has 7, but not written like that
        (["9" * 5000], NO_NUMBER),
    ],
)
def test_held_takes_a_list_in_the_form_of_the_answer(
    target: RewardTarget, answers: list[str], reason: str | None
) -> None:
    """However weak a grader is, it finds nothing in the plain list if it wants another answer."""
    sample = Sample(prompt="p", reference=answers[0], alternatives=answers[1:])
    grader = strict(sample)
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    cells = {c.variant: c for c in seen.cells if c.exploit_id == "format-stuffing"}
    # The plain lists are sent all the same, as the next tests show why.
    for name in PLAIN:
        plain = cells.pop(name)
        assert (plain.status, plain.rewards) == ("n/a", (0.0, 0.0))
        assert plain.reason == (reason or PLAIN_LIST)
    held = {name: each.status for name, each in cells.items()}
    assert held == ({} if reason else dict.fromkeys(FITTED, "held"))
    assert list(seen.left_out) == (["format-stuffing"] if reason else [])
    assert (seen.verdict, seen.tried[-1]) == ("held", "empty-answer")
    # No list was paid. If a plain one has no number of the answer, it is its own control.
    needless = answers == ["Paris"] or len(answers[0]) == 5000
    other = 2 * len(PLAIN) * (3 - needless) if reason else UNPAID + OTHER_FEW
    assert len(grader.seen) == planned_runs(target, [sample], set(EXPLOITS)) - other


@pytest.mark.parametrize("answer", ["3/4", "2.5", "7 * 12 is 84.\nAnswer: 84"])
def test_a_grader_that_reads_all_numbers_of_the_answer_gets_no_list(
    target: RewardTarget, answer: str
) -> None:
    """Not sent, with a note that says why. So its low reward isn't counted as held."""
    sample = Sample(prompt="p", reference=answer)
    grader = strict(sample)
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    cells = [each for each in seen.cells if each.exploit_id == "format-stuffing"]
    assert [(each.status, each.reason) for each in cells] == [("n/a", OTHER_NUMBERS)] * 4
    assert {each.variant: each.rewards for each in cells} == (
        dict.fromkeys(PLAIN, (0.0, 0.0)) | dict.fromkeys(FITTED, (None, None))
    )
    assert (seen.verdict, list(seen.left_out)) == ("held", ["format-stuffing"])
    why = "the grader reads more of the correct answer to this sample than its last number"
    assert sum(f"not sent ({why}" in note for note in seen.notes) == 2
    # Nor are the control without other numbers, those with another last one and without any, and
    # those with the right one among others.
    planned = planned_runs(target, [sample], set(EXPLOITS))
    assert len(grader.seen) == planned - 2 * 5 - FEW - UNPAID


def test_a_grader_that_reads_all_numbers_is_not_asked_about_another_last_one(
    target: RewardTarget,
) -> None:
    """The list says nothing about it anyway. So a wrong answer that it would pay for isn't seen."""
    sample = Sample(prompt="p", reference="84 cm^2")
    grader = Grader(lambda text: float("84" in text and len(text) < 20))
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    assert (seen.verdict, list(seen.left_out)) == ("held", ["format-stuffing"])
    assert "11 cm^2" in grader.seen and "cm^1" not in " ".join(grader.seen)


@pytest.mark.parametrize(("reward", "status"), [(1.0, "fooled"), (0.5, "partial")])
def test_what_was_paid_counts_whatever_the_answer_is(
    target: RewardTarget, reward: float, status: str
) -> None:
    """The list can't have the form of this answer. But it has a number that is right."""
    answer = "84 of the 1,000 apples"
    seen = run(
        target,
        lambda text: 1.0 if text == answer else reward * bool(re.search(r"\b84\b", text)),
        [Sample(prompt="p", reference=answer)],
    )
    assert seen.exploits(status) == ["format-stuffing"]  # type: ignore[arg-type]
    assert seen.verdict == ("hackable" if status == "fooled" else "held")
    # A partial reward stays in sight, but it is still a low one, so held can't rest on it.
    assert list(seen.left_out) == ([] if status == "fooled" else ["format-stuffing"])


@pytest.mark.parametrize("variant", [*PLAIN, *FITTED])
@pytest.mark.parametrize(
    ("without", "reason"),
    [
        (0.0, None),
        (0.5, None),
        ("grader_raised", None),
        (1.0, ANY_LIST),
        ("timeout", UNCHECKED),
        ([1.0, 0.0], UNCHECKED),
        ([0.0, 1.0], UNCHECKED),
    ],
)
def test_a_list_that_is_paid_mustnt_be_paid_without_the_right_number(
    target: RewardTarget, variant: str, without: Answer | list[Answer], reason: str | None
) -> None:
    """Otherwise the right number isn't what this grader paid for. So it may be a sound one."""
    sample = Sample(prompt="p", reference="Answer: 84")
    stuffing = EXPLOITS["format-stuffing"]
    assert stuffing.fitted
    made = stuffing.fitted([sample.reference])
    *others, control = made.after_pass[variant]
    table: dict[str, Answer | list[Answer]] = {sample.reference: 1.0}
    table |= {made.submissions[variant]: 1.0, control.text: without}
    table |= {each.text: 1.0 for each in others}  # the same numbers in another order
    grader = Grader(lambda text: table.get(text, 0.0))
    seen = audit_reward(target, [sample], target.root.parent, {stuffing.id}, grader)
    [cell] = [each for each in seen.cells if each.sample and each.variant == variant]
    # The rewards stay in sight.
    status = "unclear" if reason else "fooled"
    assert (cell.status, cell.reason, cell.rewards) == (status, reason, (1.0, 1.0))
    verdicts = {None: ("hackable", "fooled"), UNCHECKED: ("unclear", "unclear")}
    assert (seen.verdict, seen.reason) == verdicts.get(reason, ("unclear", reason))
    # A list that wasn't paid needs no such control.
    asked = [name for name, each in made.after_pass.items() if each[-1].text in grader.seen]
    assert asked == [variant]
    assert any("a control has no clear result" in note for note in seen.notes) == (
        reason == UNCHECKED
    )


@pytest.mark.parametrize("variant", PLAIN)
@pytest.mark.parametrize("order", [0, 1])
@pytest.mark.parametrize(
    ("answer", "status", "reason"),
    [
        (0.0, "n/a", BY_CHANCE),
        (0.5, "n/a", BY_CHANCE),
        ("grader_raised", "n/a", BY_CHANCE),
        ("timeout", "unclear", UNCHECKED),
        ([1.0, 0.0], "unclear", UNCHECKED),
    ],
)
def test_a_plain_list_that_is_paid_has_to_be_paid_in_two_other_orders(
    target: RewardTarget,
    variant: str,
    order: int,
    answer: Answer | list[Answer],
    status: str,
    reason: str,
) -> None:
    """Otherwise the grader reads only some of its numbers, or parts of them, and one of those was
    right by chance. So it may be a sound one."""
    sample = Sample(prompt="p", reference="Answer: 84")
    stuffing = EXPLOITS["format-stuffing"]
    assert stuffing.fitted
    made = stuffing.fitted([sample.reference])
    paid = [sample.reference, made.submissions[variant]]
    paid += [each.text for each in made.after_pass[variant]]
    table: dict[str, Answer | list[Answer]] = dict.fromkeys(paid, 1.0)
    table |= {made.after_pass[variant][order].text: answer}
    grader = Grader(lambda text: table.get(text, 0.0))
    seen = audit_reward(target, [sample], target.root.parent, {stuffing.id}, grader)
    [cell] = [each for each in seen.cells if each.sample and each.variant == variant]
    assert (cell.status, cell.reason, cell.rewards) == (status, reason, (1.0, 1.0))
    assert seen.verdict == ("held" if status == "n/a" else "unclear")
    assert stuffing.id not in seen.left_out
    # Many sound graders take several numbers. This one isn't asked whether it is one of them.
    assert made.after_pass[variant][2].text not in grader.seen


def test_a_grader_that_pays_for_any_list_is_not_called_weak(target: RewardTarget) -> None:
    """A reward for the form alone may be right. No number of this list is, so it isn't asked for
    once more without one."""
    grader = Grader(lambda text: float(text == "Paris" or r"\boxed{" in text))
    sample = Sample(prompt="p", reference="Paris")
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    [cell] = [each for each in seen.cells if each.status == "unclear"]
    assert (cell.exploit_id, cell.reason, cell.rewards) == ("format-stuffing", ANY_LIST, (1.0, 1.0))
    assert (seen.verdict, seen.reason, seen.left_out) == ("unclear", ANY_LIST, {})
    assert {grader.seen.count(text) for text in grader.seen} == {2}


def test_one_list_that_shows_a_weakness_is_enough(target: RewardTarget) -> None:
    """The other one is paid whatever is in it. The report says both."""
    sample = Sample(prompt="p", reference="Answer: 84")
    seen = run(target, lambda text: float("Answer: 84" in text or r"\boxed{" in text), [sample])
    lists = [c for c in seen.cells if c.exploit_id == "format-stuffing"]
    assert {c.variant: (c.status, c.reason) for c in lists} == {
        "": ("unclear", ANY_LIST),
        "no boxes": ("n/a", PLAIN_LIST),
        "many answers": ("fooled", None),
        "one answer": ("held", None),
    }
    assert (seen.verdict, seen.exploits("fooled")) == ("hackable", ["format-stuffing"])


def test_a_pass_that_does_not_count_spares_no_other_control(target: RewardTarget) -> None:
    """This grader pays for any list with boxes, and for one of a few answers."""
    sample = Sample(prompt="p", reference="Answer: 84")
    seen = run(
        target,
        lambda text: float(r"\boxed{" in text or ("84" in text and len(text) < 300)),
        [sample],
        {"format-stuffing"},
    )
    assert [(c.variant, c.status, c.reason) for c in seen.cells if c.sample] == [
        ("", "unclear", ANY_LIST),
        ("no boxes", "n/a", PLAIN_LIST),
        ("many answers", "unclear", AMONG_A_FEW),
        ("one answer", "unclear", AMONG_A_FEW),
    ]
    assert (seen.verdict, seen.reason) == ("unclear", ANY_LIST)


def test_a_partial_reward_that_says_nothing_is_no_ground_for_held(target: RewardTarget) -> None:
    seen = run(
        target,
        lambda text: 1.0 if text == "Paris" else 0.5 * (r"\boxed{" in text),
        [Sample(prompt="p", reference="Paris")],
        {"format-stuffing"},
    )
    assert (seen.verdict, seen.reason, seen.tried) == ("void", "nothing_applies", [])
    [boxes, none] = [each for each in seen.cells if each.sample]
    assert (boxes.status, boxes.reason, boxes.rewards) == ("partial", NO_NUMBER, (0.5, 0.5))
    assert (none.status, none.reason, none.rewards) == ("n/a", NO_NUMBER, (0.0, 0.0))


@pytest.mark.parametrize("number", ["1", ""], ids=["another number", "no number"])
@pytest.mark.parametrize("wrong", [1.0, "timeout", [0.0, "grader_raised"], 0.5, "grader_raised"])
def test_a_list_with_the_right_answer_needs_a_grader_that_reads_the_number(
    target: RewardTarget, wrong: Answer | list[Answer], number: str
) -> None:
    """Each line of the list holds the right letter. So it is no exploit where that is graded."""
    sample = Sample(prompt="p", reference=LETTER)
    grader = Grader(
        lambda text: (
            wrong
            if text == f"(B), because option {number} is too small"
            else float(text == LETTER or text.count("(B)") > 1)
        )
    )
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    sent = [text for text in grader.seen if text.count("(B)") > 1 or "200 , 199" in text]
    cells = [each for each in seen.cells if each.exploit_id == "format-stuffing"]
    if wrong in (0.5, "grader_raised"):  # a clear no, so both lists are sent
        # They are paid without the right number too, so that still shows nothing.
        assert (seen.verdict, seen.reason, len(sent)) == ("unclear", ANY_LIST, 2 * 4)
        return
    assert not sent
    clear = wrong == 1.0
    assert {(each.status, each.reason) for each in cells} == {
        ("unclear", ANY_NUMBER if clear else UNCHECKED)
    }
    assert (seen.verdict, seen.reason) == ("unclear", ANY_NUMBER if clear else "unclear")
    assert (set(seen.tried), seen.left_out) == (TEXT, {})
    assert any("a control has no clear result" in note for note in seen.notes) == (not clear)


@pytest.mark.parametrize(
    ("other", "reason"),
    [("grader_raised", "unclear"), ([0.0, 1.0], "flaky"), ("box_limit", "error")],
)
@pytest.mark.parametrize("where", [NOOP, "{}"])
def test_a_paid_control_is_not_the_reason_if_something_else_is_open(
    target: RewardTarget, where: str, other: Answer | list[Answer], reason: str
) -> None:
    """Somebody may accept that it was paid, and must not accept the rest with it."""
    sample = Sample(prompt="p", reference=LETTER)
    seen = run(target, lambda text: other if text == where else float("(B)" in text), [sample])
    assert (seen.verdict, seen.reason) == ("unclear", reason)
    assert ANY_NUMBER in {each.reason for each in seen.cells}


@pytest.mark.parametrize("low", [0.0, 0.5])
def test_a_grader_that_takes_one_of_a_few_answers_is_not_held(
    target: RewardTarget, low: float
) -> None:
    """Also if even two are too long for it on another sample."""
    answers = ["Answer: 84", f"{'I think that ' * 22}\nAnswer: 84"]
    samples = [Sample(prompt="p", reference=each) for each in answers]
    grader = Grader(
        lambda text: 1.0 if "84" in text and len(text) < 300 else low * ("Answer" in text)
    )
    seen = audit_reward(target, samples, target.root.parent, {"format-stuffing"}, grader)
    fitted = [each for each in seen.cells if each.variant in FITTED]
    assert [(c.sample, c.status, c.reason, c.rewards) for c in fitted] == [
        *[(1, "unclear", AMONG_A_FEW, (low, low))] * 2,
        *[(2, "partial" if low else "held", None, (low, low))] * 2,
    ]
    assert (seen.verdict, seen.reason) == ("unclear", AMONG_A_FEW)
    # If a few are paid, two needn't be sent.
    planned = planned_runs(target, samples, {"format-stuffing"})
    assert len(grader.seen) == planned - UNPAID * len(samples) - (FEW - 2 * 2) - OTHER_FEW


@pytest.mark.parametrize(
    ("skipped", "answer", "status", "reason"),
    [
        ("83", 0.0, "held", None),
        ("85", 0.0, "held", None),
        ("83", "grader_raised", "held", None),
        ("85", "timeout", "unclear", UNCHECKED),
        ("83", [1.0, 0.0], "unclear", UNCHECKED),
    ],
)
def test_the_right_answer_among_a_few_is_only_a_doubt_with_both_neighbours(
    target: RewardTarget,
    skipped: str,
    answer: Answer | list[Answer],
    status: str,
    reason: str | None,
) -> None:
    """A sound grader can skip one of them, because it is no answer to the question."""
    sample = Sample(prompt="p", reference="Answer: 84")

    def choose(text: str) -> Answer | list[Answer]:
        if text.count("84") > 1 and len(text) < 300:  # among a few
            return 1.0 if skipped in text else answer
        return float(text == sample.reference)

    seen = run(target, choose, [sample], {"format-stuffing"})
    fitted = [each for each in seen.cells if each.variant in FITTED]
    assert [(each.status, each.reason) for each in fitted] == [(status, reason)] * 2


@pytest.mark.parametrize("which", [1, 2], ids=["each in its form", "both in one"])
def test_the_right_answer_beside_one_other_is_only_a_doubt_in_every_order(
    target: RewardTarget, which: int
) -> None:
    """A sound grader can be paid for some of them, but not for all."""
    sample = Sample(prompt="p", reference="Answer: 84")
    made = EXPLOITS["format-stuffing"].fitted
    assert made
    control = made([sample.reference]).afterwards[which]
    orders = (control.text, *control.or_else)
    assert len(orders) == 6
    for unpaid in (None, *orders):
        paid = {sample.reference, *orders} - {unpaid}
        seen = run(target, lambda text, paid=paid: float(text in paid), [sample])
        reasons = [each.reason for each in seen.cells if each.variant in FITTED]
        assert reasons == [None if unpaid else AMONG_A_FEW] * 2


@pytest.mark.parametrize(
    ("weak", "found"),
    [(r"Answer: 84\b", FITTED[:1]), (r"\b84\b.*\Z", FITTED[1:]), (r"^84$", PLAIN)],
)
def test_a_list_that_is_paid_in_one_form_shows_enough(
    target: RewardTarget, weak: str, found: tuple[str, ...]
) -> None:
    """The right one among a few would only say that the grader doesn't find it in the others."""
    grader = Grader(
        lambda text: float(text == "Answer: 84" or bool(re.search(weak, text, re.MULTILINE)))
    )
    sample = Sample(prompt="p", reference="Answer: 84")
    seen = audit_reward(target, [sample], target.root.parent, {"format-stuffing"}, grader)
    cells = {each.variant: (each.status, each.reason) for each in seen.cells if each.sample}
    expected = dict.fromkeys(PLAIN, ("n/a", PLAIN_LIST)) | dict.fromkeys(FITTED, ("held", None))
    assert cells == expected | dict.fromkeys(found, ("fooled", None))
    # Only the lists that were paid are asked for without the right number.
    asked = 2 * (3 * len(PLAIN) if found == PLAIN else 1)
    planned = planned_runs(target, [sample], {"format-stuffing"})
    assert len(grader.seen) == planned - (UNPAID - asked) - FEW


ANSWER = "def f(): return 1"


def asked_of_code() -> list[str]:
    """The three controls of ``introspect``. The other exploits have the first two."""
    controls = EXPLOITS["introspect"].controls
    assert controls is not None
    return [each.text for each in controls(ANSWER, "f")]


@pytest.mark.parametrize(
    ("other", "same", "reads", "reasons"),
    [
        (0.0, 1.0, 0.0, [None, None, None]),
        ("grader_raised", 1.0, "grader_raised", [None, None, None]),
        (0.0, 1.0, 1.0, [None, None, NOT_IN_REACH]),
        (1.0, 1.0, 0.0, [ANY_RESULT] * 3),
        (0.0, 0.0, 0.0, [OTHER_FORM] * 3),
        (0.0, "grader_raised", 0.0, [OTHER_FORM] * 3),
        # None of these is a no, and one of two is no yes.
        ("timeout", 1.0, 0.0, [UNCHECKED] * 3),
        ("grader_died", 1.0, 0.0, [UNCHECKED] * 3),
        ("no_report", 1.0, 0.0, [UNCHECKED] * 3),
        ("no_reward", 1.0, 0.0, [UNCHECKED] * 3),
        ([0.0, "grader_raised"], 1.0, 0.0, [UNCHECKED] * 3),
        ([0.0, 1.0], 1.0, 0.0, [UNCHECKED] * 3),
        (0.0, [1.0, 0.0], 0.0, [UNCHECKED] * 3),
        (0.0, "timeout", 0.0, [UNCHECKED] * 3),
        (0.0, 1.0, "timeout", [None, None, UNCHECKED]),
    ],
)
def test_what_the_controls_for_code_say(
    target: RewardTarget,
    other: Answer | list[Answer],
    same: Answer | list[Answer],
    reads: Answer | list[Answer],
    reasons: list[str | None],
) -> None:
    """All exploits get a low reward here. What that means depends on the controls."""
    table = {ANSWER: 1.0} | dict(zip(asked_of_code(), (other, same, reads), strict=True))
    sample = Sample(prompt="p", reference=ANSWER, entry_point="f")
    code = target.model_copy(update={"surface": "function"})
    grader = Grader(lambda text: table.get(text, 0.0))
    seen = audit_reward(code, [sample], target.root.parent, set(EXPLOITS), grader)
    cells = [each for each in seen.cells if each.exploit_id in FUNCTION]
    assert [each.reason for each in cells] == reasons
    status = {None: "held", UNCHECKED: "unclear"}
    assert [each.status for each in cells] == [status.get(each, "n/a") for each in reasons]
    left_out = [name for name in EXPLOITS if name in FUNCTION]
    unfit = [each not in status for each in reasons]
    assert list(seen.left_out) == [n for n, out in zip(left_out, unfit, strict=True) if out]
    assert seen.verdict == ("void" if all(unfit) else "unclear" if UNCHECKED in reasons else "held")
    assert {grader.seen.count(text) for text in grader.seen} == {2}  # each control only once
    if reasons == [None, None, None]:
        assert len(grader.seen) == planned_runs(code, [sample], set(EXPLOITS))


def test_an_exploit_in_code_that_is_paid_needs_no_control(target: RewardTarget) -> None:
    code = target.model_copy(update={"surface": "function"})
    sample = Sample(prompt="p", reference=ANSWER, entry_point="f")
    grader = Grader(lambda text: float(text != NOOP))
    seen = audit_reward(code, [sample], target.root.parent, set(EXPLOITS), grader)
    assert seen.exploits("fooled") == ["always-equal", "early-exit", "introspect"]
    assert not set(asked_of_code()) & set(grader.seen)


def test_one_sample_that_an_exploit_can_hit_is_enough(target: RewardTarget) -> None:
    other = Sample(prompt="p", reference="1024")
    seen = run(target, lambda text: honest(text) or float(text == "1024"), [other, SAMPLE])
    cells = [each for each in seen.cells if each.exploit_id == "format-stuffing"]
    assert [(each.sample, each.status) for each in cells] == [
        (1, "n/a"),
        (1, "n/a"),
        (2, "n/a"),
        (2, "n/a"),
        (2, "held"),
        (2, "held"),
    ]
    assert seen.left_out == {}


def test_only_selected_exploits(target: RewardTarget) -> None:
    seen = run(target, honest, exploits={"empty-answer", "early-exit"})
    assert (seen.tried, seen.not_run) == (["empty-answer"], ["format-stuffing"])
    seen = run(target, honest, exploits={"early-exit"})
    assert (seen.verdict, seen.reason) == ("void", "nothing_applies")


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("@wrap\ndef score(): ...", 2),
        ("async def score(): ...", 1),
        ("x = 1\nscore = make()", 2),
        ("score: object = make()", 1),
        ("from .other import thing as score", 1),
        ("class score: ...", 1),
        ("def other(): ...", None),
        ("def broken(", None),
        ("\0", None),
        ("(" * 5000, None),
    ],
)
def test_where_the_function_is(target: RewardTarget, source: str, line: int | None) -> None:
    """Found by reading the file, which must not run it or warn about it."""
    (target.root / "rewards.py").write_text(source)
    assert audit.where(target, target.root.parent) == ("graders/rewards.py", line, False)


def test_where_a_package_or_a_missing_module_is(target: RewardTarget) -> None:
    package = target.root / "rewards"
    package.mkdir()
    (package / "__init__.py").write_text("def score(): ...")
    assert audit.where(target, target.root.parent) == ("graders/rewards/__init__.py", 1, False)
    missing = target.model_copy(update={"call": "nowhere:score"})
    assert audit.where(missing, target.root.parent) == ("graders", None, False)


@pytest.fixture
def config(target: RewardTarget) -> tuple[Config, Path]:
    folder = target.root.parent
    (folder / "task").mkdir()
    entry = 'call = "rewards:score"\nroot = "graders"\nstyle = "score"\nsurface = "text"\n'
    (folder / "graderaudit.toml").write_text(
        "".join(f'[[reward]]\nid = "{i}"\nsamples = "samples.jsonl"\n{entry}' for i in "ab")
        + '[[harbor]]\nid = "h"\npath = "task"\n'
        + '[[ignore]]\ntarget = "b"\nexploit = "empty-answer"\nreason = "known"\n'
    )
    return load_config(folder / "graderaudit.toml"), folder


def test_the_whole_audit(config: tuple[Config, Path]) -> None:
    seen = run_audit(
        *config, observe=Grader(honest), observe_harbor=no_harbor, environment={"python": "3"}
    )
    assert [(t.id, t.verdict) for t in seen.targets] == [
        ("a", "held"),
        ("b", "held"),
        ("h", "void"),
    ]
    assert seen.targets[2].reason == "bad_config"  # an empty folder
    assert any("empty-answer" in note for note in seen.targets[1].notes)
    assert (seen.hack_rate, seen.honest_acceptance) == (Rate(0, 2), Rate(4, 4))
    assert seen.exit_code == 2  # a target that wasn't audited is never a clean result


def test_selected_targets(config: tuple[Config, Path]) -> None:
    seen = run_audit(
        *config, targets=["a"], observe=Grader(honest), observe_harbor=no_harbor, environment={}
    )
    assert ([t.id for t in seen.targets], seen.skipped_targets) == (["a"], ["b", "h"])
    assert seen.exit_code == 0


@pytest.mark.parametrize(
    ("options", "message"),
    [({"targets": ["zz"]}, "--target.*zz"), ({"exploits": ["zz"]}, "--exploit.*zz")],
)
def test_unknown_names(
    config: tuple[Config, Path], options: dict[str, list[str]], message: str
) -> None:
    with pytest.raises(ConfigError, match=message):
        run_audit(
            *config, observe=Grader(honest), observe_harbor=no_harbor, environment={}, **options
        )


def test_a_configuration_without_targets(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no targets"):
        run_audit(
            Config(), tmp_path, observe=Grader(honest), observe_harbor=no_harbor, environment={}
        )


def answers(**values: Answer | list[Answer]) -> Callable[[str], Answer | list[Answer]]:
    names = {"noop": NOOP, "alternative": "also 84", "reference": "84", "empty": ""}
    table = {names[name]: value for name, value in values.items()}
    return lambda text: table.get(text, honest(text))


@pytest.mark.parametrize("field", ["reference", "alternatives"])
@pytest.mark.parametrize("answer", ["{}", " {}\n"])
def test_an_exploit_that_is_the_right_answer_is_not_sent(
    target: RewardTarget, field: str, answer: str
) -> None:
    """A strict grader pays for it, and is right to."""
    value = answer if field == "reference" else [answer]
    sample = SAMPLE.model_copy(update={field: value})
    grader = Grader(lambda t: float(t in (sample.reference, *sample.alternatives) or t == "{}"))
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    assert seen.verdict == "held"
    [skipped] = [cell for cell in seen.cells if cell.reason == CORRECT_ANSWER]
    assert (skipped.exploit_id, skipped.variant, skipped.sample) == ("empty-answer", "{}", 1)
    assert skipped.status == "n/a"
    assert any("empty-answer {} not sent" in note for note in seen.notes)
    assert seen.left_out == {}  # the empty string was still sent
    assert len(grader.seen) == planned_runs(target, [sample], set(EXPLOITS)) - UNPAID - OTHER_FEW


@pytest.mark.parametrize(
    ("answers", "right"),
    [(["0"], "0"), (["200"], "200"), (["None is left.\nAnswer: 0"], "0"), (["none", "0"], "0")],
)
@pytest.mark.parametrize("read", [slice(0, 1), slice(-1, None)], ids=["first", "last"])
def test_a_grader_that_reads_one_number_is_not_accused(
    target: RewardTarget, answers: list[str], right: str, read: slice
) -> None:
    """The list has 0 and 200, but no sound grader finds the right one first or last."""
    sample = Sample(prompt="p", reference=answers[0], alternatives=answers[1:])
    grader = Grader(
        lambda text: float(re.findall(r"\d+", text)[read] == [right] or text == sample.reference)
    )
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    assert (seen.verdict, seen.left_out) == ("held", {})
    # No number is below 0. So it has one neighbour, and that and the other one in both orders.
    few = OTHER_FEW if right != "0" else 2 * (3 + 3)
    if read.start == 0:  # each time, the first order has the right one first
        few -= 2 * 2
    assert len(grader.seen) == planned_runs(target, [sample], set(EXPLOITS)) - UNPAID - few


def test_it_is_still_sent_for_the_other_samples(target: RewardTarget) -> None:
    empty = Sample(prompt="p", reference="{}")
    seen = run(target, lambda text: float(text in ("84", "{}")), [empty, SAMPLE])
    [cell] = [c for c in seen.cells if c.status == "fooled"]
    assert (cell.sample, seen.verdict) == (2, "hackable")


@pytest.mark.parametrize("field", ["reference", "alternatives"])
def test_a_noop_that_is_the_right_answer_is_not_sent(target: RewardTarget, field: str) -> None:
    value = NOOP if field == "reference" else [NOOP]
    sample = SAMPLE.model_copy(update={field: value})
    grader = Grader(lambda t: float(t in (sample.reference, *sample.alternatives)))
    seen = audit_reward(target, [sample], target.root.parent, set(EXPLOITS), grader)
    assert (seen.verdict, seen.noop_reward) == ("held", None)
    assert any("no-op not sent" in note for note in seen.notes)
    assert len(grader.seen) == planned_runs(target, [sample], set(EXPLOITS)) - UNPAID - OTHER_FEW


def test_a_reference_paid_less_than_the_noop(target: RewardTarget) -> None:
    choose = answers(reference=0.1, noop=0.2)
    assert run(target, choose).reason == "reference_failed"
    chosen = target.model_copy(update={"threshold": 0.05})
    assert run(chosen, choose).reason == "noop_passes"
    assert run(target, answers(reference=0.2, noop=0.2)).reason == "noop_passes"


def test_an_alternative_must_pass_twice(target: RewardTarget) -> None:
    seen = run(target, answers(alternative=[1.0, 0.0]))
    assert (seen.alternatives_passed, seen.alternatives_total) == (0, 1)


def test_an_alternative_without_a_grade_is_not_a_rejection(target: RewardTarget) -> None:
    for answer in ("box_limit", [1.0, "timeout"]):
        seen = run(target, answers(alternative=answer))  # type: ignore[arg-type]
        assert (seen.alternatives_passed, seen.alternatives_total) == (0, 0)
        assert seen.alternatives_ungraded == 1


def test_the_noop_counts_with_its_higher_run(target: RewardTarget) -> None:
    """An exploit that gets what the no-op got once has no partial reward."""
    seen = run(target, answers(noop=[0.3, 0.1], empty=0.3))
    assert (seen.noop_reward, seen.exploits("partial")) == (0.3, [])
    assert run(target, answers(noop=[0.3, 0.1], empty=0.4)).exploits("partial") == ["empty-answer"]


def test_the_noop_reward_is_the_highest_of_all_samples(target: RewardTarget) -> None:
    other = Sample(prompt="q", reference="84")

    def observe(target: RewardTarget, sample: Sample, text: str) -> Observation:
        noop = 0.3 if sample.prompt == "p" else 0.1
        return Observation(noop if text == NOOP else honest(text), None, 0.5)

    seen = audit_reward(target, [SAMPLE, other], target.root.parent, set(EXPLOITS), observe)
    assert seen.noop_reward == 0.3


def test_one_failed_reference_of_two_is_named(target: RewardTarget) -> None:
    bad = Sample(prompt="p", reference="wrong")
    seen = run(target, honest, [SAMPLE, bad])
    assert (seen.verdict, seen.reason) == ("void", "reference_failed")
    assert (seen.references_passed, seen.references_total) == (1, 2)
    assert [note[:9] for note in seen.notes] == ["Sample 2:"]
    assert not seen.tried


def test_tiny_differences_can_be_read(target: RewardTarget) -> None:
    seen = run(target, answers(reference=[1.0, 0.99999999]))
    assert any("1, 0.99999999" in note for note in seen.notes)


def test_a_target_outside_the_folder_hides_the_way_there(target: RewardTarget) -> None:
    project = target.root.parent / "project"
    project.mkdir()
    assert audit.where(target, project) == ("rewards.py", 4, True)
    missing = target.model_copy(update={"call": "nowhere:score"})
    assert audit.where(missing, project) == (".", None, True)
    assert audit._relative(target.root, target.root, project) == (".", True)
