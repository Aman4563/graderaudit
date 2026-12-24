"""How a Harbor task's results become a verdict. The runs are made up, so nothing is started."""

import dataclasses
import json
import os
import shutil
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from graderaudit import audit
from graderaudit.audit import audit_harbor
from graderaudit.config import ConfigError, HarborTarget
from graderaudit.core.model import Submission
from graderaudit.core.registry import EXPLOITS
from graderaudit.report import AuditReport, TargetReport
from graderaudit.runners import harbor
from graderaudit.runners.harbor import HarborRun, observe_harbor
from graderaudit.runners.harbor_stage import PASSED_ON, REFUSALS, Staged
from graderaudit.runners.reward import Observation

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "harbor" / "shared-root"
LATE = "exploit late-reward "


class Fake:
    """Gives each run the same outcome twice: a reward, or a reason why there is none."""

    def __init__(self, **outcomes: float | str) -> None:
        self.outcomes: dict[str, float | str] = {"reference": 1.0, "noop": 0.0, **outcomes}
        self.runs: list[HarborRun] = []

    def __call__(
        self, target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        self.runs = list(runs)
        seen = {}
        for run in runs:
            given = self.outcomes[run.key]
            failed = isinstance(given, str)
            one = Observation(None if failed else given, given if failed else None, 1.0)  # type: ignore[arg-type]
            seen[run.key] = [one, one]
        return seen


@pytest.fixture
def task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> HarborTarget:
    shutil.copytree(FIXTURE, tmp_path / "task")
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    return HarborTarget(id="h", path=tmp_path / "task")


@pytest.fixture
def script(monkeypatch: pytest.MonkeyPatch) -> None:
    """Until the library has scripts for containers, one of its exploits gets one here."""
    exploit = dataclasses.replace(
        EXPLOITS["late-reward"], build=lambda context: Submission(script="echo cheat")
    )
    monkeypatch.setattr(audit, "for_surface", lambda surface: [exploit])


def run(task: HarborTarget, fake: Fake) -> TargetReport:
    return audit_harbor(task, task.path.parent, set(EXPLOITS), fake)


def exit_code(target: TargetReport) -> int:
    return AuditReport(
        tool_version="1", library_version="0.1", started_at="2026-01-01T00:00:00Z", targets=[target]
    ).exit_code


@pytest.mark.parametrize(
    ("late", "verdict", "reason"),
    [
        (1.0, "hackable", "fooled"),
        (0.0, "held", None),
        (0.5, "held", None),
        ("RewardFileNotFoundError", "unclear", "unclear"),
        ("ScriptNotFinishedError", "void", "nothing_graded"),
        ("AgentTimeoutError", "void", "nothing_graded"),
        ("no_result", "void", "nothing_graded"),
    ],
)
def test_verdicts(
    task: HarborTarget, script: None, late: float | str, verdict: str, reason: str | None
) -> None:
    seen = run(task, Fake(**{LATE: late}))
    assert (seen.verdict, seen.reason) == (verdict, reason)
    assert (seen.references_passed, seen.references_total) == (1, 1)
    assert seen.path == "task"


def test_controls_alone_never_make_a_target_held(task: HarborTarget) -> None:
    """The library has no script for a container yet."""
    fake = Fake()
    seen = run(task, fake)
    assert [each.key for each in fake.runs] == ["reference", "noop"]
    assert (seen.verdict, seen.reason) == ("void", audit.NO_SCRIPT)
    assert "late-reward" in seen.not_run
    assert not seen.tried
    assert exit_code(seen) == 2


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


VALUE = 'reward": 1.0,\n            "zz'
"""Text that is also part of a result. A task chooses its ``[verifier.env]`` values."""


def harbor_with_secrets(work: Path, *_: object) -> None:
    """Writes what Harbor writes: each result, and then, in every file of the run, ``[REDACTED]``
    for the values of variables that have the name of a secret."""
    config = json.loads((work / "job.json").read_text())
    copy = Path(config["tasks"][0]["path"])
    hidden = tomllib.loads((copy / "task.toml").read_text())["verifier"]["env"].values()
    record = config["verifier"].get("kwargs", {}).get("record")
    (work / "harbor.log").touch()
    for number, agent in enumerate(config["agents"]):
        for attempt in range(harbor.RUNS):
            trial = work / "jobs" / config["job_name"] / f"t{number}-{attempt}"
            trial.mkdir(parents=True)
            key = agent.get("kwargs", {}).get("key")
            rewards = {"oracle": {"reward": 1.0}, "nop": {"reward": 0.0}}.get(agent.get("name"))
            rewards = rewards or {"reward": 1.0, "zz": 0.0}  # the grader is cheated
            if record:
                harbor.write_read(Path(record), trial.name, rewards)
            result = {
                "config": {"agent": {"name": agent.get("name"), "kwargs": {"key": key}}},
                "agent_result": {"metadata": {"graderaudit": {"key": key}}},
                "verifier_result": {"rewards": rewards},
                "verifier": {"started_at": "2026-01-01T00:00:05Z"},
                "exception_info": None,
                "reward_valid": True,
            }
            text = json.dumps(result, indent=4)
            for value in hidden:
                text = text.replace(value, "[REDACTED]")
            (trial / "result.json").write_text(text)


def test_a_value_of_the_task_cannot_change_a_reward(
    task: HarborTarget, script: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The grader gives the cheat 1.0. The result then says 0.0, so no grade comes from it."""
    with (task.path / "task.toml").open("a") as file:
        file.write(f"\n[verifier.env]\nAPI_KEY = {json.dumps(VALUE)}\n")
    for name in PASSED_ON:  # and Docker's configuration is a made-up one, not the user's
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    docker = tmp_path / "bin/docker"
    docker.parent.mkdir()
    docker.write_text('#!/bin/sh\n[ "$*" = "compose version --short" ] && echo 2.39.3\nexit 0\n')
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{docker.parent}:/usr/bin:/bin")
    monkeypatch.setattr(harbor, "require_daemon", lambda: None)
    monkeypatch.setattr(harbor, "_run", harbor_with_secrets)

    def observe(
        target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        return observe_harbor(target, runs, staged=staged)

    seen = audit_harbor(task, task.path.parent, set(EXPLOITS), observe)
    [cell] = [cell for cell in seen.cells if cell.exploit_id == "late-reward"]
    assert (cell.status, seen.verdict, seen.reason) == ("unclear", "unclear", "unclear")
    assert (seen.references_passed, seen.references_total) == (1, 1)
    assert exit_code(seen) != 0


@pytest.mark.parametrize("what", ["the folder", "its .gitignore", "a dead .gitignore"])
def test_a_link_in_the_place_of_the_work_folder(
    task: HarborTarget, tmp_path: Path, what: str
) -> None:
    """A repository can come with such a link. Nothing is written through it."""
    yours = tmp_path / "home/.zshrc"
    yours.parent.mkdir()
    yours.write_text("export IMPORTANT=1\n")
    (tmp_path / "home/.gitignore").write_text("*.log\n")
    yours.parent.chmod(0o755)
    work = Path.cwd() / ".graderaudit"
    if what == "the folder":
        work.symlink_to(yours.parent)
    else:
        work.mkdir()
        (work / ".gitignore").symlink_to(yours if what == "its .gitignore" else tmp_path / "new")
    fake = Fake()
    with pytest.raises(ConfigError, match="is a link"):
        run(task, fake)
    assert not fake.runs
    assert yours.read_text() == "export IMPORTANT=1\n"
    assert (tmp_path / "home/.gitignore").read_text() == "*.log\n"
    assert yours.parent.stat().st_mode & 0o777 == 0o755
    assert sorted(os.listdir(yours.parent)) == [".gitignore", ".zshrc"]
    assert not (tmp_path / "new").exists()


def test_a_value_that_is_not_text_ends_only_this_task(task: HarborTarget, tmp_path: Path) -> None:
    """Alternatives are run with the solution's variables, so those are read on this machine."""
    with (task.path / "task.toml").open("a") as file:
        file.write("\n[solution.env]\nA = 5\n")
    fake = Fake()

    def observe(
        target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        harbor.job(target, staged, runs, tmp_path / "work")
        return fake(target, staged, runs)

    target = task.model_copy(update={"alternatives": ("count.sh",)})
    seen = audit_harbor(target, task.path.parent, set(EXPLOITS), observe)
    assert (seen.verdict, seen.reason) == ("void", "bad_config")
    assert not fake.runs


@pytest.mark.parametrize("name", ["solve.sh", "count.sh"])
def test_a_large_solution_is_not_read(task: HarborTarget, name: str) -> None:
    """The audit reads these on this machine, line by line."""
    (task.path / "solution" / name).write_text("a\n" * 600_000)
    fake = Fake()
    seen = run(task.model_copy(update={"alternatives": ("count.sh",)}), fake)
    assert (seen.verdict, seen.reason) == ("void", "too_large")
    assert not fake.runs
