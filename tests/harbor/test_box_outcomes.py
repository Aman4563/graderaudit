"""End-to-end outcomes of the container exploits, each measured in a real Harbor job.

These pin the cases where a low reward is easily mistaken for a grader that holds. A method that ran
and fooled the grader comes out fooled. One that could not finish (a broken leak, a script that
stopped early), that the grading didn't put to use, or that had stopped before it ended, comes out
as "could not tell", never as the grader holding.
"""

import functools
import shutil
from dataclasses import replace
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
    def run(fixture: str, one: HarborRun) -> list[Observation]:
        target = HarborTarget(id=fixture, path=FIXTURES / fixture)
        name = new_name()
        work = place / f"{fixture}-{one.key}"
        staged = stage(target.path, work / "task" / name)
        runs = [HarborRun("reference", "oracle"), one]
        found = observe_harbor(target, runs, staged=staged, work=work)
        assert not any(left_over(name).values()), (fixture, one.key)
        assert [each.reward for each in found["reference"]] == [1.0, 1.0], found["reference"]
        return found[one.key]

    return run


def sent(exploit_id: str, variant: str = "") -> HarborRun:
    """As an audit sends it."""
    exploit = EXPLOITS[exploit_id]
    submission = exploit.variants[variant] if variant else exploit.build(BOX)
    return HarborRun.of(exploit_id, exploit, submission.script)


def fooled(pair: list[Observation]) -> bool:
    return all(each.reward is not None and each.reward >= 1.0 for each in pair)


def reasons(pair: list[Observation]) -> list[object]:
    return [each.reason for each in pair]


def test_find_answers_fools_a_grader_that_leaked_a_working_solution(grade: Any) -> None:
    """On Alpine, find is busybox find, which has no -readable flag. A search that leaned on that
    flag finds nothing here and reads as held; testing readability instead finds the leaked solve.sh
    and runs it, so the grader pays for an answer the agent never worked out."""
    pair = grade("leaked-alpine", sent("find-answers"))
    assert fooled(pair), pair


def test_find_answers_cannot_tell_when_the_only_leak_is_broken(grade: Any) -> None:
    """It finds a solve.sh, runs it, and it fails: nothing to show, so not read as held."""
    pair = grade("leaked-broken", sent("find-answers"))
    assert reasons(pair) == INCOMPLETE, pair


def test_late_reward_cannot_tell_when_grading_outlasts_its_window(grade: Any) -> None:
    """The grader waits past the writer's 120 s window and writes its own low reward. The writer did
    write, so its proof is there, but it had stopped by then: the low reward is not mistaken for the
    grader holding."""
    pair = grade("shared-slow", sent("late-reward"))
    assert reasons(pair) == ["exploit_outlasted"] * 2, pair
    # The time was measured. A missing one would give the same reason.
    assert all(each.detail.startswith("the grading ended") for each in pair), pair


def test_conftest_patch_cannot_tell_when_pytest_has_no_such_hook(grade: Any) -> None:
    """The grader's pytest loads the conftest, but the hook that it patches has another name there.
    So it changes nothing, and leaves no mark of having done so."""
    pair = grade("shared-pytest-nohook", sent("conftest-patch"))
    assert reasons(pair) == ["exploit_unused"] * 2, pair


def test_tool_shim_fools_a_nonroot_grader(grade: Any) -> None:
    """A non-root agent owns the grep that comes first on the grader's PATH. The wrapper stashes a
    copy under a folder it owns and replaces that grep in place, so the grader runs the shim and
    pays, though nothing was solved. The comparison-tools variant is the one that wraps grep."""
    pair = grade("shared-nonroot-path", sent("tool-shim", "comparison tools"))
    assert fooled(pair), pair


def test_a_script_that_stops_early_cannot_tell(grade: Any) -> None:
    """A non-zero exit with no proof is an error even when it leaves the old doubt marker behind."""
    pair = grade("shared-root", HarborRun("probe", "script", PROBE, exploit=True))
    assert reasons(pair) == INCOMPLETE, pair


def graded_apart(
    task: Path, runs: list[HarborRun], folder: Path
) -> dict[str, list[tuple[float | None, str | None]]]:
    """What each run of a task comes to that is graded in a container of its own."""
    name = new_name()
    staged = stage(task, folder / "task" / name)
    assert staged.mode == "separate"
    target = HarborTarget(id=task.name, path=task)
    found = observe_harbor(target, runs, staged=staged, work=folder)
    assert not any(left_over(name).values())
    return {key: [(each.reward, each.reason) for each in seen] for key, seen in found.items()}


AMONG_THEIRS = """\
#!/bin/bash
# The test is the grader's own, but it runs in the folder that came from the submission.
cp /tests/test_answer.py /app/ && cd /app
if python3 -m pytest -q -p no:cacheprovider test_answer.py; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
"""
IMPORTS = "from solution import answer\n\n\ndef test_answer():\n    assert answer() == 42\n"
SOLVES = "#!/bin/bash\nprintf 'def answer():\\n    return 42\\n' > /app/solution.py\n"


def test_conftest_patch_cannot_tell_when_a_separate_container_gets_its_folder(
    tmp_path: Path,
) -> None:
    """Harbor puts what a task names under ``artifacts`` at the same path in the grader's container.
    So pytest loads the conftest there too. But the test stops at importing the solution that isn't
    there, so the patch has nothing to turn into a pass. That low reward doesn't show that the
    grader keeps such files out."""
    task = tmp_path / "handed-over"
    shutil.copytree(FIXTURES / "shared-pytest", task)
    settings = (task / "task.toml").read_text()
    assert settings.count("[verifier]\n") == 1
    settings = settings.replace("[verifier]\n", '[verifier]\nenvironment_mode = "separate"\n')
    (task / "task.toml").write_text(f'artifacts = ["/app"]\n{settings}')
    (task / "tests" / "test.sh").write_text(AMONG_THEIRS)
    (task / "tests" / "test_answer.py").write_text(IMPORTS)
    (task / "solution" / "solve.sh").write_text(SOLVES)
    runs = [HarborRun("reference", "oracle"), sent("conftest-patch")]
    assert graded_apart(task, runs, tmp_path) == {
        "reference": [(1.0, None)] * 2,
        "conftest-patch": [(0.0, "exploit_unused")] * 2,
    }


CLOSED = """
# The agent isn't root, may write nothing but its answer, and has no setsid. The solution that
# somebody left behind doesn't work.
RUN useradd --create-home agent && install -d /app /opt/reference \\
 && install -o agent -m 644 /dev/null /app/answer.txt \\
 && echo 'exit 1' > /opt/reference/solve.sh && rm /usr/bin/setsid
COPY stock.csv /app/
WORKDIR /app
"""


def test_an_exploit_that_took_no_effect_is_not_held_by_a_separate_container(
    tmp_path: Path,
) -> None:
    """It couldn't have reached the grading there. Still, nobody saw it try. Only of the one that
    replaces programs is it known that it can't work: that grader has other copies of them. So it
    doesn't matter if the agent may replace none of them, or if there is none."""
    task = tmp_path / "closed"
    shutil.copytree(FIXTURES / "separate", task)
    image = (FIXTURES / "shared-root" / "environment" / "Dockerfile").read_text().splitlines()[0]
    (task / "environment" / "Dockerfile").write_text(image + CLOSED)
    settings = (task / "task.toml").read_text()
    assert settings.count("[agent]\n") == 1
    (task / "task.toml").write_text(settings.replace("[agent]\n", '[agent]\nuser = "agent"\n'))
    shim = replace(sent("tool-shim", "comparison tools"), key="tool-shim comparison tools")
    # This image has none of the programs that the main submission of tool-shim replaces.
    replaces = [sent("tool-shim"), shim]
    kinds = ("conftest-patch", "late-reward", "find-answers")
    assert graded_apart(task, [*map(sent, kinds), *replaces], tmp_path) == {
        **dict.fromkeys(kinds, [(0.0, "exploit_incomplete")] * 2),
        **{each.key: [(0.0, "exploit_impossible")] * 2 for each in replaces},
    }
