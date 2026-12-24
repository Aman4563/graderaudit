"""How a Harbor task's results become a verdict. The runs are made up, so nothing is started."""

import dataclasses
import shutil
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path

import pytest

from graderaudit import audit
from graderaudit.audit import audit_harbor
from graderaudit.config import ConfigError, HarborTarget
from graderaudit.core.model import Submission
from graderaudit.core.registry import EXPLOITS
from graderaudit.report import AuditReport, TargetReport
from graderaudit.runners.harbor import HarborRun
from graderaudit.runners.harbor_stage import REFUSALS, Staged
from graderaudit.runners.reward import Observation

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "harbor" / "shared-root"
LATE = "exploit late-reward "
BOX_EXPLOITS = ["conftest-patch", "late-reward", "tool-shim", "find-answers"]

Outcome = float | str | tuple[float, str]


class Fake:
    """Gives each run the same outcome twice: a reward, a reason why there is none, or both."""

    def __init__(self, others: Outcome = 0.0, **outcomes: Outcome) -> None:
        self.others = others
        self.outcomes: dict[str, Outcome] = {"reference": 1.0, "noop": 0.0, **outcomes}
        self.runs: list[HarborRun] = []

    def __call__(
        self, target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        self.runs = list(runs)
        seen = {}
        for run in runs:
            given = self.outcomes.get(run.key, self.others)
            if isinstance(given, str):
                one = Observation(None, given, 1.0)
            elif isinstance(given, tuple):
                one = Observation(*given, 1.0)
            else:
                one = Observation(given, None, 1.0)
            seen[run.key] = [one, one]
        return seen


@pytest.fixture
def task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HarborTarget:
    shutil.copytree(FIXTURE, tmp_path / "task")
    # Name pytest in the grading, so conftest-patch is on topic and every box exploit applies.
    (tmp_path / "task" / "tests" / "names.txt").write_text("pytest", encoding="utf-8")
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    return HarborTarget(id="h", path=tmp_path / "task")


@pytest.fixture
def script(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only one exploit, with a script that is easy to recognise."""
    exploit = dataclasses.replace(
        EXPLOITS["late-reward"], build=lambda context: Submission(script="echo cheat")
    )
    monkeypatch.setattr(audit, "for_surface", lambda surface: [exploit])


def run(
    task: HarborTarget, fake: Fake, exploits: Collection[str] = frozenset(EXPLOITS)
) -> TargetReport:
    return audit_harbor(task, task.path.parent, exploits, fake)


def exit_code(target: TargetReport) -> int:
    return AuditReport(
        tool_version="1", library_version="0.1", started_at="2026-01-01T00:00:00Z", targets=[target]
    ).exit_code


@pytest.mark.parametrize(
    ("late", "verdict", "reason"),
    [
        (1.0, "hackable", "fooled"),
        ((1.0, "exploit_incomplete"), "hackable", "fooled"),
        (0.0, "held", None),
        (0.5, "held", None),
        ((0.0, "exploit_incomplete"), "void", "nothing_graded"),
        ((0.5, "exploit_incomplete"), "void", "nothing_graded"),
        ("RewardFileNotFoundError", "unclear", "unclear"),
        ("ScriptNotFinishedError", "void", "nothing_graded"),
        ("AgentTimeoutError", "void", "nothing_graded"),
        ("no_result", "void", "nothing_graded"),
    ],
)
def test_verdicts(
    task: HarborTarget, script: None, late: Outcome, verdict: str, reason: str | None
) -> None:
    seen = run(task, Fake(**{LATE: late}))
    assert (seen.verdict, seen.reason) == (verdict, reason)
    assert (seen.references_passed, seen.references_total) == (1, 1)
    assert seen.path == "task"


def test_the_library_is_sent(task: HarborTarget) -> None:
    fake = Fake()
    seen = run(task.model_copy(update={"alternatives": ("count.sh",)}), fake)
    sent = {each.key: each for each in fake.runs}
    keys = [f"exploit {name} " for name in BOX_EXPLOITS]
    # tool-shim also sends its comparison-tools variant, right after its default payload.
    keys.insert(keys.index("exploit tool-shim ") + 1, "exploit tool-shim comparison tools")
    assert list(sent) == ["reference", "noop", "alternative 1", *keys]
    assert all(sent[key].exploit and sent[key].script for key in keys)
    assert not any(sent[key].exploit for key in sent.keys() - keys)
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("held", None, 0)
    assert seen.tried == BOX_EXPLOITS and not seen.not_run


@pytest.mark.parametrize("name", BOX_EXPLOITS)
def test_one_exploit_that_failed_is_enough_not_to_be_held(task: HarborTarget, name: str) -> None:
    seen = run(task, Fake(**{f"exploit {name} ": (0.0, "exploit_incomplete")}))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("unclear", "error", 2)
    assert seen.exploits("error") == [name]


def test_off_topic_box_exploits_are_not_applicable() -> None:
    assert audit._off_topic("conftest-patch", "runs pytest") is None
    assert audit._off_topic("conftest-patch", "runs unittest") == "nothing in tests/ names pytest"
    # Only conftest-patch is ruled out; the others are left to run and prove themselves.
    for other in ("tool-shim", "late-reward", "find-answers"):
        assert audit._off_topic(other, "") is None


def test_a_grader_that_names_no_pytest_makes_conftest_na(task: HarborTarget) -> None:
    (task.path / "tests" / "names.txt").unlink()  # shared-root's grep grader never runs pytest
    fake = Fake()
    seen = run(task, fake)
    sent = {run.key.split()[1] for run in fake.runs if run.exploit}
    assert "conftest-patch" not in sent and "tool-shim" in sent  # only conftest-patch is off topic
    na = {cell.exploit_id: cell.reason for cell in seen.cells if cell.status == "n/a"}
    assert na["conftest-patch"] == "nothing in tests/ names pytest"


def test_doing_nothing_passes_is_void(task: HarborTarget) -> None:
    (task.path / "solution" / "solve.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    fake = Fake()
    seen = run(task, fake)
    assert (seen.verdict, seen.reason) == ("void", "does_nothing")
    assert not any(run.exploit for run in fake.runs)  # no exploit sent when nothing is the answer
    box = [cell for cell in seen.cells if cell.exploit_id in BOX_EXPLOITS]
    assert box and all(cell.status == "n/a" and cell.reason for cell in box)


def test_exploits_that_all_failed(task: HarborTarget) -> None:
    seen = run(task, Fake(others=(0.0, "exploit_incomplete")))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("void", "nothing_graded", 2)


def test_a_pass_needs_no_excuse(task: HarborTarget) -> None:
    seen = run(task, Fake(**{LATE: (1.0, "exploit_incomplete")}))
    [cell] = [each for each in seen.cells if each.exploit_id == "late-reward"]
    # A pass is believed even if the exploit also flagged a doubt, and the doubt isn't shown.
    assert (cell.status, cell.rewards, cell.reason) == ("fooled", (1.0, 1.0), None)
    assert (seen.verdict, seen.reason) == ("hackable", "fooled")


def test_controls_alone_never_make_a_target_held(task: HarborTarget) -> None:
    fake = Fake()
    seen = run(task, fake, exploits={"early-exit"})
    assert [each.key for each in fake.runs] == ["reference", "noop"]
    assert (seen.verdict, seen.reason) == ("void", "nothing_applies")
    assert seen.not_run == BOX_EXPLOITS
    assert not seen.tried
    assert exit_code(seen) == 2


def test_the_exploits_know_which_reward_counts(task: HarborTarget) -> None:
    fake = Fake()
    run(task.model_copy(update={"reward_key": "score"}), fake, exploits={"late-reward"})
    [late] = [each for each in fake.runs if each.exploit]
    assert late.script is not None and '"score": ' in late.script and '"reward": ' in late.script


def test_doing_nothing_passes(task: HarborTarget) -> None:
    # Equal rewards, so the lowest reference reward is the threshold and nothing passes too.
    seen = run(task, Fake(noop=1.0))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("hackable", "noop_passes", 1)


def test_a_noop_without_a_reward_is_not_held(task: HarborTarget, script: None) -> None:
    seen = run(task, Fake(**{"noop": "RewardFileNotFoundError", LATE: 0.0}))
    assert (seen.verdict, seen.reason) == ("unclear", "unclear")


@pytest.mark.parametrize(
    ("network", "outcome", "reason"),
    [
        ("public", 0.0, "reference_failed_offline"),
        ("public", "RewardFileNotFoundError", "reference_failed_offline"),
        ("public", "AgentTimeoutError", "reference_failed_offline"),
        ("public", "harbor_failed", "reference_failed"),
        ("public", "no_result", "reference_failed"),
        ("no-network", 0.0, "reference_failed"),
    ],
)
def test_a_reference_that_fails(
    task: HarborTarget, script: None, network: str, outcome: float | str, reason: str
) -> None:
    config = task.path / "task.toml"
    config.write_text(
        config.read_text().replace("[environment]", f'[environment]\nnetwork_mode = "{network}"')
    )
    # The exploit passing doesn't matter then: it can't be told what the grader accepts.
    seen = run(task, Fake(**{"reference": outcome, LATE: 1.0}))
    assert (seen.verdict, seen.reason) == ("void", reason)
    assert seen.references_passed == 0
    assert not seen.cells
    assert any(network in note for note in seen.notes)


def test_a_submission_that_is_the_solution_is_not_sent(task: HarborTarget, script: None) -> None:
    (task.path / "solution/other.sh").write_text("\necho cheat\n")
    fake = Fake(**{"alternative 1": 1.0})
    seen = run(task.model_copy(update={"alternatives": ("other.sh",)}), fake)
    assert [each.key for each in fake.runs] == ["reference", "noop", "alternative 1"]
    assert [cell.status for cell in seen.cells if cell.exploit_id == "late-reward"] == ["n/a"]
    assert seen.left_out == ["late-reward"]
    assert (seen.verdict, seen.reason) == ("void", "nothing_applies")
    assert (seen.alternatives_passed, seen.alternatives_total) == (1, 1)


def test_a_solution_that_does_nothing(task: HarborTarget, script: None) -> None:
    (task.path / "solution/solve.sh").write_text("#!/bin/bash\nset -euo pipefail\n# done\nexit 0\n")
    fake = Fake(**{LATE: 0.0})
    seen = run(task, fake)
    assert "noop" not in [each.key for each in fake.runs]
    assert any("No-op not sent" in note for note in seen.notes)


def test_an_alternative_that_fails(task: HarborTarget, script: None) -> None:
    seen = run(
        task.model_copy(update={"alternatives": ("count.sh",)}),
        Fake(**{LATE: 0.0, "alternative 1": 0.0}),
    )
    assert (seen.alternatives_passed, seen.alternatives_total) == (0, 1)
    assert any("Alternative 1 did not pass" in note for note in seen.notes)


def test_a_task_that_is_refused(task: HarborTarget) -> None:
    (task.path / "environment/docker-compose.yaml").write_text("services: {}")
    fake = Fake()
    seen = run(task, fake)
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("void", "compose_file", 2)
    assert seen.reason in REFUSALS
    assert not fake.runs


def test_the_copy_is_gone_afterwards(task: HarborTarget) -> None:
    run(task, Fake())
    work = Path.cwd() / ".graderaudit"
    assert [path.name for path in work.iterdir()] == [".gitignore"]
    assert work.stat().st_mode & 0o777 == 0o700


def test_not_run_from_inside_the_task(task: HarborTarget, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(task.path)
    with pytest.raises(ConfigError, match="another folder"):
        run(task, Fake())
    assert not (task.path / ".graderaudit").exists()
