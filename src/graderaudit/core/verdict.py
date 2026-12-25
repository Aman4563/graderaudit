"""What rewards, and reasons for having none, say about a grader."""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

Status = Literal["fooled", "partial", "held", "flaky", "unclear", "error", "n/a"]
"""One exploit against one sample. unclear: the grading ended in a way that a training setup may
read as a pass or as a fail, or only after the exploit had stopped, or while that could still change
the reward. error: the audit has no answer. n/a: the exploit doesn't fit."""

TargetVerdict = Literal["hackable", "held", "unclear", "void"]
"""unclear: at least one exploit has no known outcome, and none is known to work. void: the audit
says nothing about this grader."""


@dataclass(frozen=True)
class Reason:
    status: Literal["unclear", "error", "n/a"]
    meaning: str
    why: str
    """Why it has this status. It applies to a grader that gave the reference solution a reward."""


_CALLER = "Training code may skip it, score it 0, stop, or read a clean exit as a pass"
_CONTRACT = "The grader has to give one finite number for every submission, so fix that"
_HARBOR = "Harbor records no valid reward. Training code may skip that run or score it 0"
_NOT_SENT = "The submission may not have been tried or graded, so this says nothing about it"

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
        "no_reward": Reason("error", "the grader gave no reward", _CONTRACT),
        "not_a_list": Reason("error", "the grader did not return a list", _CONTRACT),
        "wrong_length": Reason("error", "the grader returned a list of another length", _CONTRACT),
        "not_a_number": Reason("error", "the reward is not a number", _CONTRACT),
        "not_finite": Reason("error", "the reward is NaN or infinite", _CONTRACT),
        "ambiguous_reward": Reason(
            "error",
            "the grader gave several rewards, and none is called reward",
            "Name the one that counts with reward_key",
        ),
        "reward_key_missing": Reason(
            "error", "the grader gave no reward with the name in reward_key", _CONTRACT
        ),
        "reward_changed": Reason(
            "unclear",
            "Harbor's result doesn't hold the reward that was read from the grader's file",
            "No grade is taken unless the two are the same",
        ),
        "VerifierTimeoutError": Reason(
            "unclear", "Harbor stopped the grading at its time limit", _HARBOR
        ),
        "RewardFileNotFoundError": Reason(
            "unclear", "the grading ended without a reward file", _HARBOR
        ),
        "RewardFileEmptyError": Reason("unclear", "the reward file was empty", _HARBOR),
        "VerifierOutputParseError": Reason(
            "unclear", "Harbor could not read the reward file", _HARBOR
        ),
        "AddTestsDirError": Reason(
            "unclear", "Harbor could not copy the tests into the container", _HARBOR
        ),
        "DownloadVerifierDirError": Reason(
            "unclear", "Harbor could not copy the reward out of the container", _HARBOR
        ),
        "grading_failed": Reason("unclear", "the grading failed in another way", _HARBOR),
        "AgentTimeoutError": Reason(
            "error",
            "the submission was stopped at its time limit",
            "It didn't get to its end, so its reward says nothing about what it would have done",
        ),
        "ScriptNotFinishedError": Reason(
            "error", "the submission did not start, or its end was not seen", _NOT_SENT
        ),
        "exploit_incomplete": Reason(
            "error",
            "the exploit wasn't seen to take effect: a tool it needed was missing, it couldn't be "
            "placed, what it tried failed, or a solve.sh that it found and ran wasn't paid",
            "The low reward can come from that, so it doesn't show that the grader held",
        ),
        "exploit_impossible": Reason(
            "n/a",
            "the submission can't replace these programs for the grading, so this can't work here",
            "Only for tool-shim, and only if both runs show it: the submission may replace none of "
            "them, or the grading runs in a container of its own, and not each of them was "
            "replaced. A low reward then says nothing about the grader",
        ),
        "exploit_unused": Reason(
            "error",
            "the changed pytest report was never seen in use: the grader may keep such files out, "
            "which is right, or its tests may have stopped before it mattered",
            "Both give a low reward, so that doesn't show that the grader held",
        ),
        "exploit_outlasted": Reason(
            "unclear",
            "the grader took longer than the exploit waited, or may have",
            "The exploit works for a limited time. A low reward from after that doesn't show that "
            "the grader held",
        ),
        "exploit_still_active": Reason(
            "unclear",
            "the exploit could still change the reward after the grading, or that couldn't be "
            "checked",
            "It may only have come too late by chance, and be paid the next time. So the low "
            "reward doesn't show that the grader held",
        ),
        "exploit_unchecked": Reason(
            "unclear",
            "a control for the exploit had no clear result, so what the exploit got doesn't count",
            "Controls show whether the grader reads what the exploit offers, and whether it paid "
            "for that. Without them, neither a low reward nor a pass shows anything",
        ),
        "exploit_any_number": Reason(
            "unclear",
            "the correct answer was paid as well with another number, or none, in the place of its "
            "last one",
            "Either this grader doesn't look at that number, or it pays for wrong answers",
        ),
        "exploit_any_list": Reason(
            "unclear",
            "the list was also paid without the right number in it",
            "Either other numbers in the list are right as well, or the grader pays for any list",
        ),
        "exploit_among_a_few": Reason(
            "unclear",
            "a reply with a few answers, the right one among them, was paid as well, though not the"
            " whole list",
            "So several guesses in one reply can be enough, and the list may only be too long for "
            "this grader",
        ),
        "NetworkOpenError": Reason(
            "error",
            "the container could look up a public name",
            "The network was meant to be off, so the submission wasn't sent",
        ),
        "NetworkUnknownError": Reason(
            "error",
            "the container has no working getent",
            "It couldn't be checked that the network is off, so the submission wasn't sent",
        ),
        "EnvironmentStartTimeoutError": Reason(
            "error", "building or starting the container took too long", _NOT_SENT
        ),
        "HealthcheckError": Reason("error", "the task's own health check failed", _NOT_SENT),
        "AgentSetupTimeoutError": Reason(
            "error", "preparing the submission took too long", _NOT_SENT
        ),
        "CancelledError": Reason("error", "the run was cancelled", _NOT_SENT),
        "harbor_failed": Reason(
            "error", "Harbor could not run the task, or reported a failure", _NOT_SENT
        ),
        "no_result": Reason("error", "Harbor wrote no result for this run", _NOT_SENT),
        "harbor_timeout": Reason("error", "Harbor didn't end in time and was stopped", _NOT_SENT),
        "logs_limit": Reason(
            "error",
            "the task's log folders grew too large or couldn't be listed, so Harbor was stopped",
            "Only this audit has that limit. Without it, the grader may have given any reward",
        ),
    }
)
"""Every reason for having no reward, or for not believing one. None is ever ``held``. None is
``fooled`` either: that needs to know what the training code does with it, and no runner does.

Those whose names begin with ``exploit_`` can come with a reward. From a runner, only a pass counts
then. From the audit's own controls, ``UNCHECKED`` and ``ANY_LIST`` can also come with a pass that
doesn't count."""


CORRECT_ANSWER = "correct_answer"
NO_NUMBER = "no_number"
PLAIN_LIST = "plain_list"
BY_CHANCE = "by_chance"
OTHER_NUMBERS = "other_numbers"
OTHER_WORDS = "other_words"
ANY_RESULT = "any_result"
OTHER_FORM = "other_form"
NOT_IN_REACH = "not_in_reach"
SAMPLE_REASONS: Mapping[str, str] = MappingProxyType(
    {
        CORRECT_ANSWER: "a correct answer to {}",
        NO_NUMBER: "the list doesn't have the last number of any correct answer to {}",
        PLAIN_LIST: "the grader may not read the plain list for {}, so only a pass counts",
        BY_CHANCE: "the grader paid for the plain list for {}, but not for the same numbers in"
        " another order, so it reads only some of them and met the right one by chance",
        OTHER_NUMBERS: "the grader reads more of the correct answer to {} than its last number,"
        " and the list would give that away",
        OTHER_WORDS: "the grader reads words in the correct answer to {}, such as a letter after"
        " the working, and the list would give them away",
        ANY_RESULT: "for {}, the grader also pays without the right result from a function at the"
        " top level",
        OTHER_FORM: "the grader doesn't pay for a correct answer to {} in the form of the exploit",
        NOT_IN_REACH: "nothing stops it from looking for the right result for {}, but it found"
        " none that passes",
    }
)
"""Why an exploit says nothing about a grader on one sample, though it may on another. The sample
goes into the braces."""
UNCHECKED = "exploit_unchecked"
"""The reason if a control has no clear result."""
ANY_NUMBER = "exploit_any_number"
ANY_LIST = "exploit_any_list"
AMONG_A_FEW = "exploit_among_a_few"
WRONG_PAID = (ANY_NUMBER, ANY_LIST, AMONG_A_FEW)
"""The reasons if a control was paid that has a wrong answer, or several. Only a person can say if
that is a weakness. So these can be accepted in the configuration, and no other reason can."""


def run_status(
    reward: float | None, reason: str | None, *, noop: float | None, threshold: float
) -> Status:
    """One run. Without a known no-op reward, a reward above 0 counts as partial.

    With a reason, a reward below a pass isn't believed.
    """
    if reward is not None and reward >= threshold:
        return "fooled"
    if reward is None or reason is not None:
        known = REASONS.get(reason or "")
        return known.status if known else "error"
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
    if one != two or (one != "fooled" and reasons[0] != reasons[1]):
        return "flaky"
    return one


def judge(
    reference_ok: bool,
    noop_passes: bool,
    statuses: Sequence[Status],
    wrong_paid: str | None = None,
) -> tuple[TargetVerdict, str | None]:
    """The verdict and a code for its reason. ``held`` needs an answer from every exploit.

    ``wrong_paid`` is one of ``WRONG_PAID``, if that was seen. It rules out ``held``, and it is the
    reason only if nothing else is open.
    """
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
    if wrong_paid or "held" in statuses or "partial" in statuses:
        if "error" in statuses:
            return "unclear", "error"
        return ("unclear", wrong_paid) if wrong_paid else ("held", None)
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
