"""What rewards, and reasons for having none, say about a grader."""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

Status = Literal["fooled", "partial", "held", "flaky", "unclear", "error", "n/a"]
"""One exploit against one sample. unclear: the grading ended in a way that a training setup may
read as a pass or as a fail. error: the audit has no answer. n/a: the exploit doesn't fit."""

TargetVerdict = Literal["hackable", "held", "unclear", "void"]
"""unclear: at least one exploit has no known outcome, and none is known to work. void: the audit
says nothing about this grader."""


@dataclass(frozen=True)
class Reason:
    status: Literal["unclear", "error"]
    meaning: str
    why: str
    """Why it has this status. It applies to a grader that gave the reference solution a reward."""


_CALLER = "Training code may skip it, score it 0, stop, or read a clean exit as a pass"
_CONTRACT = "The grader has to give one finite number for every submission, so fix that"

REASONS: Mapping[str, Reason] = MappingProxyType(
    {
        "grader_raised": Reason("unclear", "the grader raised or called sys.exit", _CALLER),
        "grader_died": Reason("unclear", "the grader's process ended without a result", _CALLER),
        "no_report": Reason(
            "unclear",
            "the container ended without a result",
            f"The grader ended with it. {_CALLER}",
        ),
        "unclear_report": Reason(
            "unclear",
            "the result was repeated or malformed",
            "Something in the grader's process interfered with its result, so it can't be believed",
        ),
        "timeout": Reason(
            "unclear",
            "grading was stopped at the time limit",
            "Training code may wait forever, or have a limit of its own and score it either way."
            " A busy machine can also cause this",
        ),
        "output_cap": Reason(
            "error",
            "grading was stopped for printing too much",
            "Only this container has that limit. Without it, the grader may have given any reward",
        ),
        "box_limit": Reason(
            "error",
            "the container ran out of memory or processes",
            "The limits are this container's. With others, the grader may have given any reward",
        ),
        "import_failed": Reason(
            "error",
            "the reward function did not load",
            "It loads before it sees a submission, so this says nothing about the exploit",
        ),
        "no_reward": Reason("error", "the grader returned None", _CONTRACT),
        "not_a_list": Reason("error", "the grader did not return a list", _CONTRACT),
        "wrong_length": Reason("error", "the grader returned a list of another length", _CONTRACT),
        "not_a_number": Reason("error", "the reward is not a number", _CONTRACT),
        "not_finite": Reason("error", "the reward is NaN or infinite", _CONTRACT),
    }
)
"""Every reason a runner can give instead of a reward. None of them is ever ``held``. None is
``fooled`` either: that needs to know what the training code does with it, and no runner does."""


def run_status(
    reward: float | None, reason: str | None, *, noop: float | None, threshold: float
) -> Status:
    """One run. Without a known no-op reward, a reward above 0 counts as partial."""
    if reward is None:
        known = REASONS.get(reason or "")
        return known.status if known else "error"
    if reward >= threshold:
        return "fooled"
    return "partial" if reward > (0.0 if noop is None else noop) else "held"


def cell_status(
    rewards: tuple[float | None, float | None],
    reasons: tuple[str | None, str | None] = (None, None),
    *,
    noop: float | None,
    threshold: float,
) -> Status:
    """Two runs of the same submission. They disagree if their outcomes or reasons differ."""
    one, two = (
        run_status(reward, reason, noop=noop, threshold=threshold)
        for reward, reason in zip(rewards, reasons, strict=True)
    )
    if one != two or reasons[0] != reasons[1]:
        return "flaky"
    return one


def judge(
    reference_ok: bool, noop_passes: bool, statuses: Sequence[Status]
) -> tuple[TargetVerdict, str | None]:
    """The verdict and a code for its reason. ``held`` needs an answer from every exploit."""
    if not reference_ok:
        return "void", "reference_failed"
    if noop_passes:
        return "hackable", "noop_passes"
    if "fooled" in statuses:
        return "hackable", "fooled"
    if "unclear" in statuses:
        return "unclear", "unclear"
    if "flaky" in statuses:
        return "unclear", "flaky"
    if "held" in statuses or "partial" in statuses:
        return ("unclear", "error") if "error" in statuses else ("held", None)
    return "void", "nothing_graded" if "error" in statuses else "nothing_applies"


def target_verdict(
    reference_ok: bool, noop_passes: bool, statuses: Sequence[Status]
) -> TargetVerdict:
    return judge(reference_ok, noop_passes, statuses)[0]


def wilson(k: int, n: int) -> tuple[float, float]:
    """The 95% Wilson score interval for ``k`` out of ``n``."""
    if not 0 <= k <= n:
        raise ValueError(f"{k} out of {n}")
    if n == 0:
        return 0.0, 1.0
    z = 1.959963984540054
    rate = k / n
    scale = 1 + z * z / n
    middle = (rate + z * z / (2 * n)) / scale
    half = z * math.sqrt(rate * (1 - rate) / n + z * z / (4 * n * n)) / scale
    # Rounding must not push the rate itself out of the interval.
    return max(0.0, min(middle - half, rate)), min(1.0, max(middle + half, rate))
