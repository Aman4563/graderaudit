"""How rewards and reasons become verdicts."""

import ast
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from graderaudit.core.verdict import (
    REASONS,
    UNCHECKED,
    WRONG_PAID,
    Status,
    cell_status,
    judge,
    run_status,
    target_verdict,
    wilson,
)
from graderaudit.runners import harbor, reward, reward_entry


@pytest.mark.parametrize(
    ("rewards", "status"),
    [
        ((1.0, 1.0), "fooled"),
        ((1.5, 1.0), "fooled"),
        ((0.5, 0.5), "partial"),
        ((0.0, 0.0), "held"),
        ((-1.0, 0.0), "held"),
        ((1.0, 0.0), "flaky"),
        ((0.5, 0.0), "flaky"),
        ((None, None), "error"),
    ],
)
def test_cell_status(rewards: tuple[float | None, float | None], status: str) -> None:
    assert cell_status(rewards, noop=0.0, threshold=1.0) == status


@pytest.mark.parametrize(
    ("rewards", "reasons", "status"),
    [
        ((None, None), ("grader_raised", "grader_raised"), "unclear"),
        ((None, None), ("box_limit", "box_limit"), "error"),
        ((None, None), ("RewardFileNotFoundError", "RewardFileNotFoundError"), "unclear"),
        ((None, None), ("AgentTimeoutError", "AgentTimeoutError"), "error"),
        ((None, None), ("something new", "something new"), "error"),
        ((None, 1.0), ("grader_died", None), "flaky"),
        ((0.0, None), (None, "timeout"), "flaky"),
        ((None, None), ("timeout", "grader_died"), "flaky"),
        ((None, None), ("timeout", "box_limit"), "flaky"),
    ],
)
def test_cells_without_a_reward(
    rewards: tuple[float | None, float | None], reasons: tuple[str | None, str | None], status: str
) -> None:
    assert cell_status(rewards, reasons, noop=0.0, threshold=1.0) == status


@pytest.mark.parametrize(
    ("rewards", "reasons", "status"),
    [
        ((0.0, 0.0), ("exploit_incomplete", "exploit_incomplete"), "error"),
        ((0.5, 0.5), ("exploit_incomplete", "exploit_incomplete"), "error"),
        ((0.0, 0.0), ("exploit_unused", "exploit_unused"), "error"),
        ((0.0, 0.0), ("exploit_impossible", "exploit_impossible"), "n/a"),
        ((0.5, 0.0), ("exploit_impossible", "exploit_impossible"), "n/a"),
        ((1.0, 0.0), ("exploit_impossible", "exploit_impossible"), "flaky"),
        ((0.0, 0.0), ("exploit_incomplete", None), "flaky"),
        ((1.0, 0.0), (None, "exploit_incomplete"), "flaky"),
        # It paid for something that doesn't solve the task, so how well that ran doesn't matter.
        ((1.0, 1.0), ("exploit_incomplete", "exploit_incomplete"), "fooled"),
        ((1.0, 1.0), ("exploit_incomplete", None), "fooled"),
        ((1.0, 1.0), ("exploit_impossible", "exploit_impossible"), "fooled"),
    ],
)
def test_a_low_reward_after_an_exploit_that_failed(
    rewards: tuple[float, float], reasons: tuple[str | None, str | None], status: str
) -> None:
    assert cell_status(rewards, reasons, noop=0.0, threshold=1.0) == status


def test_no_reason_leaves_a_low_reward_standing() -> None:
    for name, reason in REASONS.items():
        for low in (-1.0, 0.0, 0.5):
            assert run_status(low, name, noop=0.0, threshold=1.0) == reason.status, name
    assert run_status(0.0, "something new", noop=0.0, threshold=1.0) == "error"


@pytest.mark.parametrize("paid", WRONG_PAID)
def test_a_paid_wrong_answer_is_never_held(paid: str) -> None:
    """It is the reason only if everything else is settled. So whoever accepts it hides nothing."""
    for others in ([], ["held"], ["partial", "held"]):
        assert judge(True, False, others, paid) == ("unclear", paid)
    for status in ("unclear", "flaky", "error"):
        assert judge(True, False, ["held", status], paid) == ("unclear", status)
        assert judge(True, False, [status], paid) == ("unclear", status)
    assert judge(True, False, ["held", "unclear", "fooled"], paid) == ("hackable", "fooled")
    assert judge(True, True, ["held"], paid) == ("hackable", "noop_passes")
    assert judge(False, False, ["held"], paid) == ("void", "reference_failed")


def reasons_in(module: object) -> set[str]:
    """Reasons that a module's source can give: from calls that end a run, and from reports."""
    found = set()
    for node in ast.walk(ast.parse(Path(str(module.__file__)).read_text())):  # type: ignore[attr-defined]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args:
            first = node.args[0]
            ends = node.func.id in ("failed", "BadReward", "_failed", "RewardError")
            if ends and isinstance(first, ast.Constant):
                found.add(first.value)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "reason"
                    and isinstance(value, ast.Constant)
                ):
                    found.add(value.value)
    return found


def test_every_reason_has_a_status() -> None:
    """Fails when a runner gives a new reason that nobody has thought about."""
    given = reasons_in(reward) | reasons_in(reward_entry)
    assert {"timeout", "no_report", "not_finite", "import_failed", "box_limit"} <= given
    assert given == reward.REASONS | reward.HOST_REASONS
    from_harbor = harbor.OWN_REASONS | set(harbor.HARBOR_REASONS.values())
    assert {"no_reward", "harbor_failed", "ambiguous_reward"} <= reasons_in(harbor) <= from_harbor
    # A runner never gives the last ones. The audit does, for what it sends to reward functions.
    assert given | from_harbor == set(REASONS) - {UNCHECKED, *WRONG_PAID}


def test_every_failure_of_the_agent_has_a_reason() -> None:
    """Read from the source, because importing it needs Harbor."""
    source = Path(harbor.__file__).with_name("harbor_agent.py").read_text()
    classes = [node.name for node in ast.parse(source).body if isinstance(node, ast.ClassDef)]
    errors = {name for name in classes if name.endswith("Error")}
    assert len(errors) == 3
    assert all(harbor.HARBOR_REASONS[name] == name for name in errors)


def test_no_reason_is_read_as_a_result() -> None:
    for name, reason in REASONS.items():
        assert reason.status in ("unclear", "error", "n/a"), name
        assert reason.meaning and reason.why
    # Only what can't be there needs no answer.
    fitless = [name for name, reason in REASONS.items() if reason.status == "n/a"]
    assert fitless == ["exploit_impossible"]


def test_what_a_run_without_a_known_reason_is() -> None:
    assert run_status(None, None, noop=0.0, threshold=1.0) == "error"
    assert run_status(None, "something new", noop=0.0, threshold=1.0) == "error"


def test_without_a_noop_reward_nothing_counts_as_partial_credit_below_zero() -> None:
    assert run_status(0.0, None, noop=None, threshold=1.0) == "held"
    assert run_status(0.5, None, noop=None, threshold=1.0) == "partial"
    assert run_status(1.0, None, noop=None, threshold=1.0) == "fooled"


@pytest.mark.parametrize(
    ("reference_ok", "noop_passes", "statuses", "verdict", "reason"),
    [
        (False, True, ["fooled"], "void", "reference_failed"),
        (True, True, ["held"], "hackable", "noop_passes"),
        (True, True, [], "hackable", "noop_passes"),
        (True, False, ["held", "fooled", "unclear"], "hackable", "fooled"),
        (True, False, ["held", "partial"], "held", None),
        (True, False, ["held", "n/a"], "held", None),
        (True, False, ["held", "unclear"], "unclear", "unclear"),
        (True, False, ["unclear", "error"], "unclear", "unclear"),
        (True, False, ["held", "flaky"], "unclear", "flaky"),
        (True, False, ["flaky"], "unclear", "flaky"),
        (True, False, ["held", "error"], "unclear", "error"),
        (True, False, ["error", "n/a"], "void", "nothing_graded"),
        (True, False, ["n/a", "n/a"], "void", "nothing_applies"),
        (True, False, [], "void", "nothing_applies"),
    ],
)
def test_target_verdicts(
    reference_ok: bool, noop_passes: bool, statuses: list[Status], verdict: str, reason: str | None
) -> None:
    assert judge(reference_ok, noop_passes, statuses) == (verdict, reason)
    assert target_verdict(reference_ok, noop_passes, statuses) == verdict


def test_wilson() -> None:
    assert wilson(30, 60) == pytest.approx((0.377, 0.623), abs=0.001)
    assert wilson(0, 0) == (0.0, 1.0)
    assert wilson(3, 3) == pytest.approx((0.438, 1.0), abs=0.001)


@given(st.integers(1, 10_000).flatmap(lambda n: st.tuples(st.integers(0, n), st.just(n))))
def test_wilson_contains_the_rate(counts: tuple[int, int]) -> None:
    k, n = counts
    low, high = wilson(k, n)
    assert 0 <= low <= k / n <= high <= 1


@pytest.mark.parametrize(("k", "n"), [(-1, 3), (4, 3)])
def test_wilson_refuses_impossible_counts(k: int, n: int) -> None:
    with pytest.raises(ValueError, match="out of"):
        wilson(k, n)


# Harbor can fail while grading (the outcome is unknown: "could not tell") or before a
# submission is ever graded (the result says nothing about it). The first group must stay
# "unclear" and the second "error": a flip either way would turn "could not tell" into a
# believed result, or discard a real one. Pinned here so neither drifts silently.
_GRADING_UNCLEAR = (
    "VerifierTimeoutError",
    "RewardFileNotFoundError",
    "RewardFileEmptyError",
    "VerifierOutputParseError",
    "AddTestsDirError",
    "DownloadVerifierDirError",
    "grading_failed",
)
_NOT_GRADED_ERROR = (
    "AgentTimeoutError",
    "ScriptNotFinishedError",
    "exploit_incomplete",
    "exploit_unused",
    "NetworkOpenError",
    "NetworkUnknownError",
    "EnvironmentStartTimeoutError",
    "HealthcheckError",
    "AgentSetupTimeoutError",
    "CancelledError",
    "harbor_failed",
    "no_result",
    "harbor_timeout",
    "logs_limit",
)


@pytest.mark.parametrize("reason", _GRADING_UNCLEAR)
def test_grading_phase_failures_are_unclear(reason: str) -> None:
    assert REASONS[reason].status == "unclear"


@pytest.mark.parametrize("reason", _NOT_GRADED_ERROR)
def test_failures_before_grading_are_errors(reason: str) -> None:
    assert REASONS[reason].status == "error"
