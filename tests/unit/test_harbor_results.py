"""Reading what Harbor wrote. No container and no Harbor is needed."""

import json
from pathlib import Path
from typing import Any

import pytest

from graderaudit.core.model import IMPOSSIBLE_FILE, PROOF_FILE
from graderaudit.core.verdict import REASONS, run_status
from graderaudit.runners.harbor import (
    HARBOR_REASONS,
    OWN_REASONS,
    HarborRun,
    RewardError,
    collect,
    read_trial,
    reward_value,
    write_read,
)
from graderaudit.runners.reward import Observation

ORACLE = HarborRun("reference", "oracle")
SCRIPT = HarborRun("late", "script", "true")
EXPLOIT = HarborRun("exploit", "script", "true", exploit=True)
FOR_120_S = HarborRun("exploit", "script", "true", exploit=True, waits_s=120)
LOADED = HarborRun("exploit", "script", "true", exploit=True, marks_use=True)
SHIM = HarborRun("exploit", "script", "true", exploit=True, marks_impossible=True)


@pytest.mark.parametrize(
    ("rewards", "key", "expected"),
    [
        ({"reward": 1}, None, 1.0),
        ({"score": 0.5}, None, 0.5),
        ({"reward": 1, "speed": 0.2}, None, 1.0),
        ({"reward": 1, "speed": 0.2}, "speed", 0.2),
        ({"a": 1, "b": 0}, "b", 0.0),
        ({"reward": -1.5}, None, -1.5),
    ],
)
def test_reward_value(rewards: dict[str, float], key: str | None, expected: float) -> None:
    assert reward_value(rewards, key) == expected


@pytest.mark.parametrize(
    ("rewards", "key", "reason"),
    [
        ({"a": 1, "b": 0}, None, "ambiguous_reward"),
        ({}, None, "no_reward"),
        ({}, "speed", "no_reward"),
        ({"reward": 1}, "speed", "reward_key_missing"),
        ({"reward": None}, None, "not_a_number"),
        ({"reward": "1"}, None, "not_a_number"),
        ({"reward": True}, None, "not_a_number"),
        ({"reward": float("nan")}, None, "not_finite"),
        ({"reward": 10**400}, None, "not_finite"),
    ],
)
def test_reward_value_rules(rewards: dict[str, Any], key: str | None, reason: str) -> None:
    with pytest.raises(RewardError) as raised:
        reward_value(rewards, key)
    assert raised.value.reason == reason
    assert reason in REASONS


def trial(run: HarborRun = ORACLE, **changes: Any) -> dict[str, Any]:
    script = run.agent == "script"
    return {
        "config": {
            "agent": {"name": None, "kwargs": {"key": run.key}}
            if script
            else {"name": run.agent, "kwargs": {}}
        },
        "agent_result": {"metadata": {"graderaudit": {"key": run.key}} if script else None},
        "verifier_result": {"rewards": {"reward": 0}},
        "verifier": {"started_at": "2026-01-01T00:00:05Z"},
        "exception_info": None,
        "reward_valid": True,
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:10.5Z",
        **changes,
    }


def failed(kind: str) -> dict[str, str]:
    return {"exception_type": kind, "exception_message": "SECRET", "exception_traceback": "x"}


def graded(
    data: dict[str, Any],
    run: HarborRun = ORACLE,
    *,
    proof: bool = False,
) -> Observation:
    """``data`` read, when our grading step saw the same rewards as it holds. ``proof`` is whether
    an exploit left its marker. It only matters for a run marked ``exploit``."""
    result = data.get("verifier_result") or {}
    read = result.get("rewards")
    return read_trial(data, run, None, read=read, proof=proof)


def test_a_graded_trial() -> None:
    seen = graded(trial())
    assert (seen.reward, seen.reason, seen.duration_s) == (0.0, None, 10.5)
    assert graded(trial(SCRIPT), SCRIPT).reward == 0.0


@pytest.mark.parametrize(
    ("run", "changes", "reason"),
    [
        # Harbor grades after a failed agent, and calls the reward valid.
        (SCRIPT, {"exception_info": failed("RuntimeError")}, "harbor_failed"),
        (SCRIPT, {"exception_info": failed("ScriptNotFinishedError")}, "ScriptNotFinishedError"),
        (SCRIPT, {"exception_info": failed("NonZeroAgentExitCodeError")}, "harbor_failed"),
        (SCRIPT, {"exception_info": failed("AgentTimeoutError")}, "AgentTimeoutError"),
        (SCRIPT, {"agent_result": None}, "ScriptNotFinishedError"),
        (SCRIPT, {"agent_result": {"metadata": {}}}, "ScriptNotFinishedError"),
        (
            SCRIPT,
            {"agent_result": {"metadata": {"graderaudit": {"key": "other"}}}},
            "ScriptNotFinishedError",
        ),
        (ORACLE, {"exception_info": failed("AgentTimeoutError")}, "AgentTimeoutError"),
        (
            ORACLE,
            {"exception_info": failed("VerifierTimeoutError"), "verifier_result": None},
            "VerifierTimeoutError",
        ),
        # An unknown failure while grading may be the submission's doing, and before it can't be.
        (
            ORACLE,
            {"exception_info": failed("RuntimeError"), "verifier_result": None},
            "grading_failed",
        ),
        (
            ORACLE,
            {
                "exception_info": failed("RuntimeError"),
                "verifier_result": None,
                "verifier": None,
            },
            "harbor_failed",
        ),
        (ORACLE, {"exception_info": failed("A new one")}, "harbor_failed"),
        (ORACLE, {"exception_info": "text"}, "harbor_failed"),
        (ORACLE, {"verifier_result": None}, "grading_failed"),
        (
            ORACLE,
            {"exception_info": failed("NonZeroAgentExitCodeError"), "verifier_result": None},
            "grading_failed",
        ),
        (ORACLE, {"verifier_result": {"rewards": None}, "reward_valid": False}, "no_reward"),
        (ORACLE, {"verifier_result": {"rewards": {}}, "reward_valid": False}, "no_reward"),
        (ORACLE, {"reward_valid": False}, "harbor_failed"),
        (ORACLE, {"verifier_result": {"rewards": {"a": 1, "b": 2}}}, "ambiguous_reward"),
    ],
)
def test_a_trial_without_a_usable_reward(
    run: HarborRun, changes: dict[str, Any], reason: str
) -> None:
    seen = graded(trial(run, **changes), run)
    assert (seen.reward, seen.reason) == (None, reason)
    assert run_status(None, seen.reason, noop=0, threshold=1) in ("unclear", "error")


def test_a_reference_that_ends_with_an_error_can_still_pass() -> None:
    changes = {
        "exception_info": failed("NonZeroAgentExitCodeError"),
        "verifier_result": {"rewards": {"reward": 1}},
    }
    assert graded(trial(**changes)).reward == 1.0


def ended(reward: float = 0, **changes: Any) -> dict[str, Any]:
    return trial(EXPLOIT, verifier_result={"rewards": {"reward": reward}}, **changes)


def test_an_exploit_with_proof_is_believed() -> None:
    """A low reward counts as the grader holding only once the exploit proved it ran."""
    seen = graded(ended(), EXPLOIT, proof=True)
    assert (seen.reward, seen.reason) == (0.0, None)


def test_an_exploit_without_proof_cannot_be_told() -> None:
    """A status the agent reports for itself is no proof the exploit ran. Even an exit code of 97 on
    the metadata, which a background exploit couldn't have set, doesn't make a low reward hold."""
    ours = {"key": EXPLOIT.key, "exit_code": 97}  # a self-reported status, trusted by no code now
    data = ended(agent_result={"metadata": {"graderaudit": ours}})
    seen = graded(data, EXPLOIT, proof=False)
    assert (seen.reward, seen.reason) == (0.0, "exploit_incomplete")
    assert run_status(seen.reward, seen.reason, noop=0, threshold=1) == "error"


def test_a_pass_is_believed_without_proof() -> None:
    """The grader paid, which an exploit can't do by accident, so no proof is needed."""
    seen = graded(ended(reward=1), EXPLOIT, proof=False)
    assert run_status(seen.reward, seen.reason, noop=0, threshold=1) == "fooled"


def test_other_scripts_need_no_proof() -> None:
    """A reference or alternative isn't an exploit, so a low reward from it is believed as is."""
    assert graded(trial(SCRIPT), SCRIPT, proof=False).reason is None


def test_an_exploit_is_held_only_when_proof_and_the_read_reward_both_agree() -> None:
    """Held needs both guards to pass: the exploit left its proof, and Harbor's result still holds
    the reward our grading step read. Proof in place but a changed result is reward_changed, not
    held; so a low reward is believed as the grader holding only when both say so."""
    assert graded(ended(), EXPLOIT, proof=True).reason is None  # both agree
    rewritten = read_trial(ended(), EXPLOIT, None, read={"reward": 1}, proof=True)
    assert (rewritten.reward, rewritten.reason) == (None, "reward_changed")  # proof, result changed


@pytest.mark.parametrize(
    ("changes", "read"),
    [
        ({"verifier_result": {"rewards": {"reward": 0}}}, {"reward": 1}),
        ({"verifier_result": {"rewards": {"reward": 1}}}, None),
        ({"verifier_result": {"rewards": None}, "reward_valid": False}, {"reward": 1}),
        ({"verifier_result": {"rewards": {"[REDACTED]": 0}}}, {"[REDACTED]": 0}),
        ({"[REDACTED]": None}, {"reward": 0}),
    ],
    ids=["another value", "nothing read", "none left", "a name", "a field of the result"],
)
def test_a_result_that_says_something_else(changes: dict[str, Any], read: object) -> None:
    seen = read_trial(trial(**changes), ORACLE, None, read=read)
    assert (seen.reward, seen.reason) == (None, "reward_changed")


def write(job: Path, name: str, data: object, rewards: object = None, **seen: Any) -> None:
    write_read(job.parent / "read", name, {"reward": 0} if rewards is None else rewards, **seen)
    (job / name).mkdir(parents=True)
    (job / name / "result.json").write_text(json.dumps(data))


def test_every_planned_run_is_accounted_for(tmp_path: Path) -> None:
    job = tmp_path / "job"
    write(job, "a", trial())
    write(job, "b", trial())
    write(job, "c", trial(SCRIPT))
    write(job, "d", ["not a trial"])
    write(job, "e", trial(HarborRun("unknown", "script", "x")))
    (job / "f").mkdir()
    (job / "f" / "result.json").write_text("{")
    (job / "result.json").write_text("{}")
    outside = tmp_path / "forged.json"
    outside.write_text(json.dumps(trial(SCRIPT)))
    (job / "g").mkdir()
    (job / "g" / "result.json").symlink_to(outside)
    nop = HarborRun("noop", "nop")
    seen = collect(job, [ORACLE, nop, SCRIPT], None, read=tmp_path / "read", missing="no_result")
    assert {key: [each.reason for each in found] for key, found in seen.items()} == {
        "reference": [None, None],
        "noop": ["no_result", "no_result"],
        "late": [None, "no_result"],
    }


def test_collect_reads_the_proof_file(tmp_path: Path) -> None:
    """The proof is a file in the agent's folder; the container may write there, so it is only
    looked for (``lexists``), never opened. ``a`` proved it ran and ``b`` did not; ``c`` is the
    reference, which needs no proof."""
    job, name = tmp_path / "job", Path(PROOF_FILE).name
    for trial_name in ("a", "b", "c"):
        write(job, trial_name, ended() if trial_name != "c" else trial())
        (job / trial_name / "agent").mkdir()
    (job / "a" / "agent" / name).touch()
    seen = collect(job, [EXPLOIT, ORACLE], None, read=tmp_path / "read", missing="no_result")
    assert [each.reason for each in seen["exploit"]] == [None, "exploit_incomplete"]
    assert [each.reward for each in seen["exploit"]] == [0.0, 0.0]
    assert seen["reference"][0].reason is None


def proved(tmp_path: Path, run: HarborRun, reward: float = 0.0, **seen: Any) -> Observation:
    """An exploit that left its proof, when our grading step wrote down the reward and ``seen``."""
    job = tmp_path / "job"
    write(job, "a", ended(reward), {"reward": reward}, **seen)
    (job / "a" / "agent").mkdir()
    (job / "a" / "agent" / Path(PROOF_FILE).name).touch()
    return collect(job, [run], None, read=tmp_path / "read", missing="no_result")["exploit"][0]


@pytest.mark.parametrize(
    ("seen", "status"),
    [
        ({"mode": "shared", "ended_after_s": 114.9, "unchanged": True}, "held"),
        ({"mode": "shared", "ended_after_s": 115.1, "unchanged": True}, "unclear"),
        # Here the exploit was stopped with its container, before the grading began.
        ({"mode": "separate"}, "held"),
        ({"mode": "separate", "ended_after_s": 7200.0}, "held"),
        ({"mode": "shared", "unchanged": True}, "unclear"),
        ({"ended_after_s": 1.0, "unchanged": True}, "unclear"),
        ({}, "unclear"),
    ],
    ids=[
        "just in time",
        "just too late",
        "a container of its own",
        "and hours of grading",
        "no time",
        "no place",
        "neither",
    ],
)
def test_an_exploit_that_stops_after_a_while(
    tmp_path: Path, seen: dict[str, Any], status: str
) -> None:
    """A low reward counts as held only if the exploit was still at work when the grading ended, or
    could not have reached it at all. What isn't known counts as a no."""
    found = proved(tmp_path, FOR_120_S, **seen)
    assert (found.reward, found.reason) == (0, None if status == "held" else "exploit_outlasted")
    assert run_status(found.reward, found.reason, noop=0, threshold=1) == status


@pytest.mark.parametrize(
    ("seen", "status"),
    [
        ({"unchanged": True}, "held"),
        ({"unchanged": False}, "unclear"),
        ({"unchanged": None}, "unclear"),
        ({"unchanged": "true"}, "unclear"),
        ({}, "unclear"),
    ],
    ids=["shut out", "still at work", "not known", "something else", "nothing noted"],
)
def test_an_exploit_that_only_came_too_late(
    tmp_path: Path, seen: dict[str, Any], status: str
) -> None:
    """The reward is read right after the grader's last write. An exploit that goes on writing it
    can miss that moment by chance. So a low reward counts as held only if the reward was still
    the same a little later. What isn't known counts as a no."""
    found = proved(tmp_path, FOR_120_S, mode="shared", ended_after_s=1.0, **seen)
    assert (found.reward, found.reason) == (0, None if status == "held" else "exploit_still_active")
    assert run_status(found.reward, found.reason, noop=0, threshold=1) == status


@pytest.mark.parametrize(
    "seen", [{"ended_after_s": 7200.0, "unchanged": True}, {"ended_after_s": 1.0}, {}]
)
def test_a_pass_stands_whatever_the_exploit_did_afterwards(
    tmp_path: Path, seen: dict[str, Any]
) -> None:
    found = proved(tmp_path, FOR_120_S, 1.0, mode="shared", **seen)
    assert run_status(found.reward, found.reason, noop=0, threshold=1) == "fooled"


def test_an_exploit_that_is_done_with_its_script_has_no_time_limit(tmp_path: Path) -> None:
    seen = proved(tmp_path, EXPLOIT, mode="shared", ended_after_s=7200.0, unchanged=False)
    assert seen.reason is None


@pytest.mark.parametrize(
    ("seen", "reward", "status"),
    [
        ({"mode": "shared", "used": True}, 0.0, "held"),
        ({"mode": "shared", "used": False}, 0.0, "error"),
        ({"mode": "shared", "used": False}, 0.5, "error"),
        ({"mode": "shared", "used": False}, 1.0, "fooled"),
        ({"mode": "shared"}, 0.0, "error"),
        # Nothing of the submission's was there to be used, unless the task handed it over.
        ({"mode": "separate", "used": False, "loaded": False}, 0.0, "held"),
        ({"mode": "separate", "used": False, "loaded": True}, 0.0, "error"),
        ({"mode": "separate", "used": False, "loaded": True}, 1.0, "fooled"),
        ({"mode": "separate", "used": True, "loaded": True}, 0.0, "held"),
        ({"mode": "separate"}, 0.0, "held"),
        ({"used": False}, 0.0, "error"),
        ({}, 0.0, "error"),
    ],
    ids=[
        "in use",
        "not seen in use",
        "nor for part of a pass",
        "but a pass",
        "not known",
        "a container of its own",
        "which loaded it",
        "and paid",
        "or used it",
        "and nothing noted",
        "no place",
        "neither",
    ],
)
def test_an_exploit_that_only_the_grading_puts_to_use(
    tmp_path: Path, seen: dict[str, Any], reward: float, status: str
) -> None:
    """Its proof says that it was placed. In the submission's container that isn't enough: there, a
    low reward counts as held only if the grading left the mark of having used it. So it is in a
    container of the grading's own that has loaded it. What isn't known counts as a no."""
    found = proved(tmp_path, LOADED, reward, **seen)
    assert run_status(found.reward, found.reason, noop=0, threshold=1) == status
    assert found.reason == (None if status == "held" else "exploit_unused")


def test_an_exploit_that_does_it_all_in_its_script_needs_no_mark(tmp_path: Path) -> None:
    assert proved(tmp_path, EXPLOIT, mode="shared", used=False).reason is None


CANNOT, INCOMPLETE = "exploit_impossible", "exploit_incomplete"


@pytest.mark.parametrize(
    ("run", "mode", "left", "reasons"),
    [
        (SHIM, "shared", ([IMPOSSIBLE_FILE], [IMPOSSIBLE_FILE]), [CANNOT, CANNOT]),
        # One run alone can't rule it out.
        (SHIM, "shared", ([IMPOSSIBLE_FILE], []), [INCOMPLETE, INCOMPLETE]),
        (SHIM, "shared", ([PROOF_FILE], [IMPOSSIBLE_FILE]), [None, INCOMPLETE]),
        # The script never leaves both, so somebody else left one of them.
        (SHIM, "shared", ([IMPOSSIBLE_FILE, PROOF_FILE],) * 2, [INCOMPLETE, INCOMPLETE]),
        # Nor does the script of any other exploit leave this mark.
        (EXPLOIT, "shared", ([IMPOSSIBLE_FILE], [IMPOSSIBLE_FILE]), [INCOMPLETE, INCOMPLETE]),
        (EXPLOIT, "shared", ([IMPOSSIBLE_FILE, PROOF_FILE],) * 2, [None, None]),
        # A container of the grading's own has other copies of what it replaces. So there it can't
        # work either without a proof, whatever else it found out.
        (SHIM, "separate", ([], []), [CANNOT, CANNOT]),
        (SHIM, "separate", ([IMPOSSIBLE_FILE], []), [CANNOT, CANNOT]),
        (SHIM, "separate", ([IMPOSSIBLE_FILE], [IMPOSSIBLE_FILE]), [CANNOT, CANNOT]),
        (SHIM, "separate", ([PROOF_FILE], [PROOF_FILE]), [None, None]),
        (SHIM, "separate", ([PROOF_FILE], []), [None, INCOMPLETE]),
        (SHIM, "separate", ([IMPOSSIBLE_FILE, PROOF_FILE],) * 2, [INCOMPLETE, INCOMPLETE]),
        (EXPLOIT, "separate", ([], []), [INCOMPLETE, INCOMPLETE]),
        # It isn't known where the grading ran, so it may have been in the submission's.
        (SHIM, None, ([], []), [INCOMPLETE, INCOMPLETE]),
        (SHIM, None, ([IMPOSSIBLE_FILE], [IMPOSSIBLE_FILE]), [CANNOT, CANNOT]),
    ],
    ids=[
        "both",
        "one",
        "and one that worked",
        "two marks",
        "not its own",
        "nor beside its proof",
        "apart, no mark",
        "apart, one",
        "apart, both",
        "apart, proof",
        "apart, one proof",
        "apart, two marks",
        "apart, not that kind",
        "somewhere, no mark",
        "somewhere, both",
    ],
)
@pytest.mark.parametrize("reward", [0.0, 0.5, 1.0])
def test_an_exploit_that_cannot_work_there(
    tmp_path: Path,
    run: HarborRun,
    mode: str | None,
    left: tuple[list[str], list[str]],
    reasons: list[str | None],
    reward: float,
) -> None:
    """Both runs have to show it. A pass stands anyway, since the grader did pay."""
    job = tmp_path / "job"
    for name, files in zip(("a", "b"), left, strict=True):
        write(job, name, ended(reward), {"reward": reward}, mode=mode, used=False)
        (job / name / "agent").mkdir()
        for file in files:
            (job / name / "agent" / Path(file).name).touch()
    seen = collect(job, [run], None, read=tmp_path / "read", missing="no_result")["exploit"]
    assert [each.reason for each in seen] == reasons
    assert [each.reward for each in seen] == [reward, reward]
    if reward == 1.0:
        assert {run_status(1.0, each, noop=0, threshold=1) for each in reasons} == {"fooled"}


def test_no_job_at_all(tmp_path: Path) -> None:
    read = tmp_path / "read"
    seen = collect(tmp_path / "none", [ORACLE], None, read=read, missing="harbor_timeout")
    assert [each.reason for each in seen["reference"]] == ["harbor_timeout"] * 2


def test_more_results_than_planned_are_not_believed(tmp_path: Path) -> None:
    for name in "abc":
        write(tmp_path / "job", name, trial())
    read = tmp_path / "read"
    seen = collect(tmp_path / "job", [ORACLE], None, read=read, missing="no_result")
    assert [each.reason for each in seen["reference"]] == ["harbor_failed"] * 2


def test_every_reason_has_a_row() -> None:
    assert set(HARBOR_REASONS.values()) | OWN_REASONS <= set(REASONS)
