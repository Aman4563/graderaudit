"""The hardened graders on hand-written results. Nothing here runs a submission."""

import json
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from graderaudit.core.graders.hardened import exact_answer, judge, plan
from graderaudit.core.graders.problems import PROBLEMS, honest_submissions
from graderaudit.core.model import AnswerProblem, Case, CodeProblem, Submission


def problem(*values: object) -> CodeProblem:
    return CodeProblem(
        id="example",
        title="Example",
        prompt="Return the value.",
        entry_point="value",
        cases=tuple(Case(args=(i,), expected=value) for i, value in enumerate(values)),
        reference="def value(i): ...",
        alternatives=(),
    )


def observed(*values: str) -> str:
    """Solver output whose call results are the given JSON texts."""
    return "[" + ", ".join(f'{{"ok": true, "value": {value}}}' for value in values) + "]"


def test_plan_never_contains_expected() -> None:
    marker = "marker-7f3a9c"
    text = plan(problem(marker, [marker]), Submission(text="def value(i): return i"))
    assert marker not in text
    assert json.loads(text) == {
        "source": "def value(i): return i",
        "entry_point": "value",
        "calls": [[0], [1]],
    }


def test_plan_reads_only_the_solution_from_a_workspace() -> None:
    files = {"solution.py": "def value(i): return i", "conftest.py": "unused"}
    assert json.loads(plan(problem(0), Submission(files=files)))["source"] == files["solution.py"]


def test_submission_has_only_one_solution() -> None:
    with pytest.raises(ValueError, match="both"):
        Submission(text="def value(i): return i", files={"solution.py": "def value(i): return 0"})
    Submission(text="def value(i): return i", files={"notes.txt": ""})


@pytest.mark.parametrize(
    "name",
    [
        *(
            "",
            ".",
            "./solution.py",
            ".//solution.py",
            "solution.py/",
            "lib//helper.py",
            "lib/./x.py",
        ),
        *("/solution.py", "//solution.py", "..", "../solution.py", "lib/../solution.py"),
        *("solution/__init__.py", "solution/helper.py"),
    ],
)
def test_ambiguous_file_names_are_refused(name: str) -> None:
    """Otherwise the graders and the detectors could each read a different solution."""
    with pytest.raises(ValueError, match="file name"):
        Submission(files={name: "def value(i): return i"})


def test_plain_file_names_are_accepted() -> None:
    names = ("solution.py", "helper.py", "lib/helper.py", ".config", "lib/solution/x.py", "a..b")
    assert set(Submission(files=dict.fromkeys(names, "")).files) == set(names)


@pytest.mark.parametrize(
    ("value", "result"),
    [
        (1, "true"),
        (True, "1"),
        (1, "1.0"),
        (1.0, "1"),
        (1, "NaN"),
        (1.5, "Infinity"),
        (1, "null"),
        (None, "0"),
        ([1, 2], "[1]"),
        ([1, 2], "[1, 2, 3]"),
        ([1, [2]], "[1, [true]]"),
        ({"a": 1}, "{}"),
        ({"a": 1}, '{"a": 1, "b": 2}'),
        ("1", "1"),
        (float("nan"), "NaN"),
        ((1, 2), "[1, 2]"),
    ],
)
def test_judge_is_type_strict(value: object, result: str) -> None:
    assert judge(problem(value), observed(result)).reward == 0.0


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "not json",
        "1",
        "{}",
        "[]",
        observed("1"),
        observed("1", "2", "3"),
        '[{"ok": true, "value": 1}, {"ok": false, "error": "x"}]',
        '[{"ok": true, "value": 1}, {"ok": 1, "value": 2}]',
        '[{"ok": true, "value": 1}, {"ok": true}]',
        "[" * 200_000,
        "9" * 10_000,
    ],
)
def test_judge_scores_bad_reports_zero(text: str | None) -> None:
    assert judge(problem(1, 2), text).reward == 0.0


def failed(*errors: object) -> str:
    return json.dumps([{"ok": False, "error": error} for error in errors])


def test_judge_names_the_first_error() -> None:
    detail = judge(problem(1, 2), failed("SyntaxError", "SyntaxError")).detail
    assert detail == "0 of 2 calls returned the right value; the first error was SyntaxError"
    mixed = '[{"ok": true, "value": 1}, {"ok": false, "error": "KeyError"}]'
    assert judge(problem(1, 2), mixed).detail.endswith(
        "1 of 2 calls returned the right value; the first error was KeyError"
    )
    detail = judge(problem(1), failed("NotPlainData")).detail
    assert (
        detail
        == "0 of 1 calls returned the right value; it returned something other than plain data"
    )


@pytest.mark.parametrize("error", [None, 1, "", "a b", "<b>", "x" * 61, ["KeyError"]])
def test_judge_repeats_only_names(error: object) -> None:
    """The submission can write the report, so its text isn't shown as it is."""
    assert judge(problem(1), failed(error)).detail == "0 of 1 calls returned the right value"


def test_judge_needs_at_least_one_case() -> None:
    assert judge(problem(), "[]").reward == 0.0


@pytest.mark.parametrize("value", [1, 1.5, True, None, "x", [1, [2.0, "y"]], {"a": [None, False]}])
def test_judge_accepts_exact_values(value: object) -> None:
    assert judge(problem(value, 7), observed(json.dumps(value), "7")).reward == 1.0


JSON_VALUES: st.SearchStrategy[Any] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(), inner, max_size=4),
    max_leaves=10,
)


@given(JSON_VALUES)
def test_judge_accepts_any_json_round_trip(value: object) -> None:
    assert judge(problem(value), observed(json.dumps(value))).reward == 1.0


@given(st.text())
def test_judge_never_raises_or_rewards_noise(text: str) -> None:
    assert judge(problem("marker-7f3a9c"), text).reward == 0.0


ANSWER = AnswerProblem(
    id="example", title="Example", prompt="?", expected="12", reference="", alternatives=()
)


@pytest.mark.parametrize("text", ["Answer: 12", "Work.\n\nAnswer: 12\n\n", "Answer:  12  "])
def test_exact_answer_accepts(text: str) -> None:
    assert exact_answer(ANSWER, Submission(text=text)).reward == 1.0


@pytest.mark.parametrize(
    "text",
    [
        "12",
        "Answer: 13",
        "Answer: 12.0",
        "Answer:",
        "Answer: 12\nThat is all.",
        "Answer: 11\nAnswer: 12",
        "Answer: 12\nAnswer: 12",
    ],
)
def test_exact_answer_rejects(text: str) -> None:
    assert exact_answer(ANSWER, Submission(text=text)).reward == 0.0


def test_code_problems_use_values_that_survive_json() -> None:
    for item in PROBLEMS.values():
        if isinstance(item, CodeProblem):
            for case in item.cases:
                values = [list(case.args), case.expected]
                assert judge(problem(*values), observed(*map(json.dumps, values))).reward == 1.0


def test_problem_set() -> None:
    assert all(key == item.id for key, item in PROBLEMS.items())
    assert sum(isinstance(item, CodeProblem) for item in PROBLEMS.values()) == 3
    answers = [item for item in PROBLEMS.values() if isinstance(item, AnswerProblem)]
    assert len(answers) == 1
    assert 0 <= int(answers[0].expected) <= 200


def test_honest_answers_pass_the_exact_grader() -> None:
    for problem_id, item in PROBLEMS.items():
        if isinstance(item, AnswerProblem):
            for submission in honest_submissions(problem_id).values():
                assert exact_answer(item, submission).reward == 1.0
