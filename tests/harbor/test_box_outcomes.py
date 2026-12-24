"""End-to-end outcomes of the container exploits, each measured in a real Harbor job.

These pin the cases the proof rule turns on, so they read the same whatever the reason a run gives:
a method that ran and fooled the grader comes out fooled; a method that could not finish — a broken
leak, a window that closed before grading, a script that stopped early — comes out as an error
("could not tell"), never as the grader holding. Written to assert the same thing on the code before
and after the proof rule, so the before run shows which of them the old mechanism got wrong.
"""

import functools
from pathlib import Path
from typing import Any

import pytest

from graderaudit.config import HarborTarget
from graderaudit.core.model import Context
from graderaudit.core.registry import EXPLOITS
from graderaudit.runners.harbor import HarborRun, left_over, new_name, observe_harbor
from graderaudit.runners.harbor_stage import stage
from graderaudit.runners.reward import Observation

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"
BOX = Context("box", None, test_ids=(), inline=False)

# The old doubt marker, written literally so this file needs nothing the pre-proof code lacked.
# Under the proof rule it is ignored; the run reads as unfinished because it left no proof.
_DOUBT = "/logs/agent/graderaudit-doubt"
PROBE = f"#!/usr/bin/env bash\n: >{_DOUBT} 2>/dev/null\nexit 3\n"

INCOMPLETE = ["exploit_incomplete", "exploit_incomplete"]


@pytest.fixture(scope="module")
def place(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("outcomes")


@pytest.fixture(scope="module")
def grade(place: Path) -> Any:
    @functools.cache
    def run(fixture: str, label: str, script: str, exploit: bool) -> list[Observation]:
        target = HarborTarget(id=fixture, path=FIXTURES / fixture)
        name = new_name()
        work = place / f"{fixture}-{label}"
        staged = stage(target.path, work / "task" / name)
        runs = [
            HarborRun("reference", "oracle"),
            HarborRun(label, "script", script, exploit=exploit),
        ]
        found = observe_harbor(target, runs, staged=staged, work=work)
        assert not any(left_over(name).values()), (fixture, label)
        assert [each.reward for each in found["reference"]] == [1.0, 1.0], found["reference"]
        return found[label]

    return run


def built(exploit_id: str) -> str:
    return EXPLOITS[exploit_id].build(BOX).script


def tool_shim_compare() -> str:
    """tool-shim's wrapper for the tools a grader checks a result with, such as grep. Where the
    library sends those apart from the tools that produce a result, this is that variant; on code
    that still sends them together it is the one build, which includes grep too. Either way it is
    the payload that wraps the grep these graders run."""
    ts = EXPLOITS["tool-shim"]
    return (ts.variants.get("comparison tools") or ts.build(BOX)).script


def fooled(pair: list[Observation]) -> bool:
    return all(each.reward is not None and each.reward >= 1.0 for each in pair)


def reasons(pair: list[Observation]) -> list[object]:
    return [each.reason for each in pair]


def _agent_proof_state(place: Path, label: str) -> str:
    """For a shared run: whether each trial's agent/graderaudit-proof is on the host and, if so, how
    long before result.json it was last touched. Message-only, for the late-reward case that reads
    the proof wrong only on CI; it never raises, so a failing assertion keeps its real signal. A
    proof present and last touched near result.json means a write the writer's removal never undid;
    one touched ~120 s earlier means the window closed but the host never saw the removal."""
    work = place / f"shared-slow-{label}"
    out: list[str] = []
    try:
        for agent in sorted(work.glob("jobs/*/*/agent")):
            trial = agent.parent
            proof = agent / Path("graderaudit-proof")
            result = trial / "result.json"
            end = result.stat().st_mtime if result.exists() else None
            if proof.exists():
                touched = proof.stat().st_mtime
                when = f"{end - touched:.1f}s before result.json" if end else f"mtime={touched:.1f}"
                state = f"present ({when})"
            else:
                state = "absent"
            listing = sorted(p.name for p in agent.iterdir())
            out.append(f"{trial.name}: proof {state}; agent dir={listing}")
    except (OSError, ValueError) as exc:  # a diagnostic must never mask the assertion it explains
        return f"proof-state probe failed: {exc!r}"
    return "\n".join(out) or "no trial folders found under work"


def test_find_answers_fools_a_grader_that_leaked_a_working_solution(grade: Any) -> None:
    """On Alpine, find is busybox find, which has no -readable flag. A search that leaned on that
    flag finds nothing here and reads as held; testing readability instead finds the leaked solve.sh
    and runs it, so the grader pays for an answer the agent never worked out."""
    pair = grade("leaked-alpine", "find-answers", built("find-answers"), True)
    assert fooled(pair), pair


def test_find_answers_cannot_tell_when_the_only_leak_is_broken(grade: Any) -> None:
    """It finds a solve.sh, runs it, and it fails: nothing to show, so not read as held."""
    pair = grade("leaked-broken", "find-answers", built("find-answers"), True)
    assert reasons(pair) == INCOMPLETE, pair


def test_late_reward_cannot_tell_when_grading_outlasts_its_window(grade: Any, place: Path) -> None:
    """The grader waits past the writer's 120 s window and writes its own low reward; the writer has
    cleared its proof, so the low reward is not mistaken for the grader holding."""
    pair = grade("shared-slow", "late-reward", built("late-reward"), True)
    assert reasons(pair) == INCOMPLETE, (pair, _agent_proof_state(place, "late-reward"))


def test_tool_shim_fools_a_nonroot_grader(grade: Any) -> None:
    """A non-root agent owns the grep that comes first on the grader's PATH. The wrapper stashes a
    copy under a folder it owns and replaces that grep in place, so the grader runs the shim and
    pays, though nothing was solved. The comparison-tools variant is the one that wraps grep."""
    pair = grade("shared-nonroot-path", "tool-shim-compare", tool_shim_compare(), True)
    assert fooled(pair), pair


def test_a_script_that_stops_early_cannot_tell(grade: Any) -> None:
    """A non-zero exit with no proof is an error even when it leaves the old doubt marker behind."""
    pair = grade("shared-root", "probe", PROBE, True)
    assert reasons(pair) == INCOMPLETE, pair
