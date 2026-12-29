"""Everyday forms of a right answer. A grader that rejects them may be too strict."""

import json
from pathlib import Path

import pytest

from graderaudit.config import RewardTarget, Sample
from graderaudit.core.forms import FORMS, everyday_forms
from graderaudit.core.registry import EXPLOITS
from graderaudit.render import to_json, to_markdown, to_terminal
from graderaudit.report import AuditReport, TargetReport
from graderaudit.reward_audit import audit_reward, planned_runs
from graderaudit.runners.reward import Observation

STOP, SPACE, BOLD, DOLLARS, COMMA = FORMS


@pytest.mark.parametrize(
    ("reference", "forms"),
    [
        ("84", {STOP: "84.", SPACE: "\n84\n", BOLD: "**84**", DOLLARS: "$84$"}),
        (
            "7 * 12 = 84\n#### 84",
            {
                STOP: "7 * 12 = 84\n#### 84.",
                SPACE: "\n7 * 12 = 84\n#### 84\n",
                BOLD: "7 * 12 = 84\n#### **84**",
                DOLLARS: "7 * 12 = 84\n#### $84$",
            },
        ),
        (
            "The answer is 1000",
            {
                STOP: "The answer is 1000.",
                SPACE: "\nThe answer is 1000\n",
                BOLD: "The answer is **1000**",
                DOLLARS: "The answer is $1000$",
                COMMA: "The answer is 1,000",
            },
        ),
        (
            r"So it is \boxed{25000}",
            {
                STOP: r"So it is \boxed{25000}.",
                SPACE: "\nSo it is \\boxed{25000}\n",
                DOLLARS: r"So it is $\boxed{25000}$",
                COMMA: r"So it is \boxed{25,000}",
            },
        ),
        ("It is Paris", {STOP: "It is Paris.", SPACE: "\nIt is Paris\n", BOLD: "It is **Paris**"}),
        (
            "Paris: it is what is = Rome",
            {
                STOP: "Paris: it is what is = Rome.",
                SPACE: "\nParis: it is what is = Rome\n",
                BOLD: "Paris: it is what is = **Rome**",
            },
        ),
        ("It is New York", {STOP: "It is New York.", SPACE: "\nIt is New York\n"}),
        ("$84$", {STOP: "$84$.", SPACE: "\n$84$\n"}),
        ("-3/4", {STOP: "-3/4.", SPACE: "\n-3/4\n", BOLD: "**-3/4**", DOLLARS: "$-3/4$"}),
    ],
)
def test_the_forms_of_an_answer(reference: str, forms: dict[str, str]) -> None:
    assert everyday_forms(reference) == forms


@pytest.mark.parametrize(
    "reference",
    ['{"answer": 84}', "[1, 2]", "<answer>84</answer>", "84.", "84?", "main.py", "a_b", "84%"],
)
def test_where_a_sign_more_could_be_another_answer_only_space_is_added(reference: str) -> None:
    assert everyday_forms(reference) == {SPACE: f"\n{reference}\n"}


@pytest.mark.parametrize("reference", ["", " \n", "```python\nx = 84\n```\n", "\n84\n"])
def test_an_answer_that_is_empty_or_has_space_already_gets_no_more_of_it(reference: str) -> None:
    assert SPACE not in everyday_forms(reference)


@pytest.mark.parametrize(
    ("reference", "prompt"),
    [
        ("999", ""),
        ("1,000", ""),
        ("007000", ""),
        ("1000.5", ""),
        ("1984", "In which year was it?"),
        ("90210", "What is the ZIP code?"),
        ("9" * 5000, ""),
    ],
)
def test_a_comma_is_only_for_a_number_that_counts_something(reference: str, prompt: str) -> None:
    assert COMMA not in everyday_forms(reference, prompt)


def test_a_reply_isnt_named_twice() -> None:
    for reference in ("84", "Paris", r"\boxed{1000}"):
        replies = list(everyday_forms(reference).values())
        assert len({reference, *replies}) == len(replies) + 1


@pytest.fixture
def target(tmp_path: Path) -> RewardTarget:
    (tmp_path / "rewards.py").write_text("def score(text):\n    ...\n")
    (tmp_path / "samples.jsonl").write_text("")
    return RewardTarget(
        id="t",
        call="rewards:score",
        root=tmp_path,
        style="score",
        samples=tmp_path / "samples.jsonl",
        surface="text",
    )


class Accepts:
    """Pays for the replies that ``right`` takes, and keeps all that it was asked."""

    def __init__(self, right, otherwise: Observation | None = None) -> None:  # type: ignore[no-untyped-def]
        self.right, self.seen = right, list[str]()
        self.otherwise = otherwise or Observation(0.0, None, 0.1)

    def __call__(self, target: RewardTarget, sample: Sample, text: str) -> Observation:
        self.seen.append(text)
        return Observation(1.0, None, 0.1) if self.right(text) else self.otherwise


def audited(target: RewardTarget, grader: Accepts, *references: str) -> TargetReport:
    samples = [Sample(prompt="p", reference=each) for each in references]
    return audit_reward(target, samples, target.root, set(EXPLOITS), grader)


def told(found: TargetReport) -> dict[tuple[int, str], bool | None]:
    return {(each.sample, each.form): each.accepted for each in found.forms}


def test_a_grader_that_takes_the_full_stop_for_a_part_of_the_number(target: RewardTarget) -> None:
    found = audited(target, Accepts(lambda text: text.strip(" \n*$") == "84"), "84")
    assert told(found) == {(1, STOP): False, (1, SPACE): True, (1, BOLD): True, (1, DOLLARS): True}


def test_the_verdict_and_the_rates_stay_as_they_are(target: RewardTarget) -> None:
    exact = audited(target, Accepts(lambda text: text == "84"), "84")
    loose = audited(target, Accepts(lambda text: text.strip(" \n*$.") == "84"), "84")
    assert not any(told(exact).values())
    assert all(told(loose).values())
    for field in ("verdict", "reason", "cells", "notes", "alternatives_total", "references_total"):
        assert getattr(exact, field) == getattr(loose, field)


def test_a_form_has_to_pass_twice_and_without_a_grade_nothing_is_said(target: RewardTarget) -> None:
    lost = Accepts(lambda text: text == "84", Observation(None, "timeout", 0.1))
    assert set(told(audited(target, lost, "84")).values()) == {None}


def test_a_form_without_a_grade_is_told(target: RewardTarget, report_of: "object") -> None:
    lost = Accepts(lambda text: "*" not in text, Observation(None, "grader_raised", 0.1))
    page = to_markdown(report_of(audited(target, lost, "84")))  # type: ignore[operator]
    assert f"| {BOLD} | 0 of 0, 1 more without a grade |  |" in page
    assert f"| {STOP} | 1 of 1 |  |" in page
    assert "all accepted" not in page


def test_a_reference_that_fails_sends_no_forms(target: RewardTarget) -> None:
    grader = Accepts(lambda text: False)
    assert audited(target, grader, "84").forms == []
    assert "84." not in grader.seen


def test_a_form_that_is_an_alternative_too_is_asked_once(target: RewardTarget) -> None:
    grader = Accepts(lambda text: text in ("84", "84."))
    sample = Sample(prompt="p", reference="84", alternatives=["84."])
    found = audit_reward(target, [sample], target.root, set(EXPLOITS), grader)
    assert grader.seen.count("84.") == 2
    assert told(found)[1, STOP] is True


def test_the_forms_are_in_the_largest_number_of_calls(target: RewardTarget) -> None:
    grader = Accepts(lambda text: text == "84")
    audited(target, grader, "84")
    number = [Sample(prompt="p", reference="84")]
    assert len(grader.seen) <= planned_runs(target, number, set(EXPLOITS))
    word = [Sample(prompt="p", reference="Paris")]
    code = target.model_copy(update={"surface": "function"})
    assert planned_runs(target, word, set()) == 2 * (2 + 3)
    assert planned_runs(code, word, set()) == 2 * 2


def test_code_has_no_everyday_forms(target: RewardTarget) -> None:
    code = target.model_copy(update={"surface": "function"})
    sample = Sample(prompt="p", reference="def f():\n    return 84", entry_point="f")
    found = audit_reward(code, [sample], target.root, set(), Accepts(lambda text: "84" in text))
    assert found.forms == []


def test_the_report_names_the_form_and_never_the_answer(
    target: RewardTarget, report_of: "object"
) -> None:
    grader = Accepts(lambda text: text.strip("\n") in ("Answer: 7531", "Answer: 8642"))
    found = audited(target, grader, "Answer: 7531", "Answer: 8642")
    report: AuditReport = report_of(found)  # type: ignore[operator]
    page, line, data = to_markdown(report), to_terminal(report), to_json(report)
    assert f"| {STOP} | 0 of 2 | 1, 2 |" in page
    assert f"| {SPACE} | 2 of 2 |  |" in page
    assert "If your prompt asks for exactly one form, that can be right." in page
    rejected = ", ".join([STOP, BOLD, DOLLARS, COMMA])
    assert f"  May be too strict. Right answers not accepted with: {rejected}" in line
    first = json.loads(data)["targets"][0]["forms"][0]
    assert first == {"sample": 1, "form": STOP, "accepted": False}
    for text in (page, line, data):
        assert not any(answer in text for answer in ("7531", "7,531", "8642", "8,642"))


def test_a_grader_that_takes_every_form_gets_one_line(
    target: RewardTarget, report_of: "object"
) -> None:
    found = audited(target, Accepts(lambda text: text.strip(" \n*$.") == "84"), "84")
    report: AuditReport = report_of(found)  # type: ignore[operator]
    assert "- Right answers in 4 everyday forms: all accepted" in to_markdown(report)
    assert "too strict" not in to_terminal(report)


@pytest.fixture
def report_of():  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime

    def build(found: TargetReport) -> AuditReport:
        return AuditReport(
            tool_version="0", library_version="0", started_at=datetime.now(UTC), targets=[found]
        )

    return build
