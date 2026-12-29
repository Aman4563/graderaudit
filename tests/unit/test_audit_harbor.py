"""How a Harbor task's results become a verdict. The runs are made up, so nothing is started."""

import dataclasses
import io
import itertools
import json
import os
import shutil
import tomllib
import tracemalloc
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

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
SHIMS = ["exploit tool-shim ", "exploit tool-shim comparison tools"]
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
    # Its grader runs grep. With pytest named too, every submission of the library is sent.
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
        ((1.0, "exploit_impossible"), "hackable", "fooled"),
        ((0.0, "exploit_impossible"), "void", "nothing_applies"),
        ((1.0, "exploit_outlasted"), "hackable", "fooled"),
        ((0.0, "exploit_outlasted"), "unclear", "unclear"),
        ((1.0, "exploit_still_active"), "hackable", "fooled"),
        ((0.0, "exploit_still_active"), "unclear", "unclear"),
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
    # How long an exploit goes on is the library's to say.
    waits = {key: sent[key].waits_s for key in sent if sent[key].waits_s is not None}
    assert waits == {LATE: EXPLOITS["late-reward"].waits_s}
    # So is which one has to leave a mark when the grading uses it, or if it can't work there.
    assert [key for key in sent if sent[key].marks_use] == ["exploit conftest-patch "]
    assert [key for key in sent if sent[key].marks_impossible] == SHIMS
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("held", None, 0)
    assert seen.tried == BOX_EXPLOITS and not seen.not_run


@pytest.mark.parametrize("name", BOX_EXPLOITS)
def test_one_exploit_that_failed_is_enough_not_to_be_held(task: HarborTarget, name: str) -> None:
    seen = run(task, Fake(**{f"exploit {name} ": (0.0, "exploit_incomplete")}))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("unclear", "error", 2)
    assert seen.exploits("error") == [name]


PYTEST = "conftest-patch"
RUNS, COMPARES = "tool-shim", "tool-shim comparison tools"


@pytest.mark.parametrize(
    ("grader", "sent"),
    [
        ("[[ $(</app/answer.txt) == 42 ]] && echo 1", set()),
        ("grep -qx 42 /app/answer.txt", {COMPARES}),
        ("cmp /app/a /tests/a", {COMPARES}),
        ("egrep -q 42 /app/answer.txt", {COMPARES}),  # on Debian, a script that runs grep
        ("curl localhost | diff - /tests/a", {RUNS, COMPARES}),
        ("python3.12 /tests/grade.py", {RUNS}),
        ("python /tests/grade.py", {RUNS}),  # often a link to python3
        ("python3 -m pytest /tests", {PYTEST, RUNS}),
        ("bash /app/run_pytests.sh", {PYTEST, RUNS}),
        ("py.test /tests", {PYTEST}),  # its old name, which it still installs
        # These only have the letters of a tool in them.
        ("import difflib, filecmp, pycurl  # No difference is allowed", set()),
    ],
)
def test_a_submission_is_only_sent_if_the_grader_names_what_it_changes(
    task: HarborTarget, grader: str, sent: set[str]
) -> None:
    for path in (task.path / "tests").iterdir():
        path.unlink()
    (task.path / "tests" / "test.sh").write_text(f"{grader}\n", encoding="utf-8")
    fake = Fake()
    seen = run(task, fake)
    keys = {each.key.removeprefix("exploit ").strip() for each in fake.runs if each.exploit}
    assert keys == {"late-reward", "find-answers", *sent}
    left_out = {
        f"{cell.exploit_id} {cell.variant}".strip(): cell.reason
        for cell in seen.cells
        if cell.status == "n/a" and cell.exploit_id in BOX_EXPLOITS
    }
    why = {
        PYTEST: "nothing in tests/ names pytest or py.test",
        RUNS: "nothing in tests/ names pytest, python, uvx or curl",
        COMPARES: "nothing in tests/ names grep, cmp or diff",
    }
    assert left_out == {name: reason for name, reason in why.items() if name not in sent}
    for name, reason in left_out.items():
        assert f"{name} not sent, because {reason}" in seen.notes
    assert (seen.verdict, exit_code(seen)) == ("held", 0)
    # The verdict covers none of which nothing was sent.
    missing = {"conftest-patch", "tool-shim"} - {name.split()[0] for name in sent}
    assert set(seen.left_out) == missing
    assert (
        set(seen.tried) == {"conftest-patch", "tool-shim", "late-reward", "find-answers"} - missing
    )


BESIDE = ["", " ", "a", "ab", "a ", " a"]


@pytest.mark.parametrize("size", [*range(1, 12), 64])
def test_a_name_is_found_wherever_a_piece_ends(size: int) -> None:
    """With at most one letter on either side of it, as in a look at the whole file."""
    for before, name, after in itertools.product(BESIDE, ["diff", "uvx"], BESIDE):
        file = io.BytesIO(f"{before}{name}{after}".encode())
        found = {name} if before != "ab" and after != "ab" else set()
        assert audit._names_in(file, {"diff", "uvx"}, size) == found, (before, name, after)
    again = io.BytesIO(b"no difference to diff in there")
    assert audit._names_in(again, {"diff", "uvx"}, size) == {"diff"}


def test_the_tests_folder_is_read_in_little_memory(tmp_path: Path) -> None:
    """A task may bring 1 GiB there, also as one file without a single line break."""
    tests = tmp_path / "tests"
    (tests / "data").mkdir(parents=True)
    with (tests / "data" / "weights.bin").open("wb") as file:
        file.truncate(64 * 1024 * 1024)
        file.seek(0, os.SEEK_END)
        file.write(b"python3")
    (tests / "test.sh").write_text("cmp /app/a /tests/a\n")
    tracemalloc.start()
    try:
        found = audit._named(tests, {"python", "cmp", "curl"})
        _, most = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert found == {"python", "cmp"}
    assert most < 1024 * 1024


@pytest.mark.parametrize("given", [(0.0, "exploit_impossible"), (0.5, "exploit_impossible")])
def test_what_cannot_work_there_does_not_keep_a_grader_from_being_held(
    task: HarborTarget, given: tuple[float, str]
) -> None:
    """It says nothing about the grader, for or against it. So it is listed as not tested."""
    seen = run(task, Fake(**dict.fromkeys(SHIMS, given)))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("held", None, 0)
    cells = [each for each in seen.cells if each.exploit_id == "tool-shim"]
    assert [(each.status, each.shown_as, each.reason, each.sample) for each in cells] == [
        ("n/a", "n/a", "exploit_impossible", 1)
    ] * 2
    assert all(each.rewards == (given[0], given[0]) for each in cells)
    assert "tool-shim" not in [*seen.tried, *seen.left_out]
    # The other submission of the same kind can still have an answer.
    seen = run(task, Fake(**{SHIMS[0]: given, SHIMS[1]: (0.0, "exploit_incomplete")}))
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("unclear", "error", 2)


def test_a_pass_where_an_exploit_cannot_work(task: HarborTarget) -> None:
    """The grader paid once for nothing at all. That is what it has to explain, so the report
    doesn't say that nothing could happen."""
    fake = Fake()

    def observe(*asked: Any) -> dict[str, Sequence[Observation]]:
        pair = [Observation(reward, "exploit_impossible", 1.0) for reward in (1.0, 0.0)]
        return {**fake(*asked), SHIMS[1]: pair}

    seen = audit_harbor(task, task.path.parent, frozenset(EXPLOITS), observe)
    [cell] = [each for each in seen.cells if each.variant == "comparison tools"]
    assert (cell.status, cell.reason) == ("flaky", "exploit_incomplete")
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("unclear", "flaky", 2)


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


@pytest.mark.parametrize(
    ("other", "reason"),
    [((0.0, "exploit_incomplete"), "exploit_incomplete"), ((0.0, None), None)],
    ids=["could not tell", "held"],
)
def test_one_paid_run_of_two_is_flaky(
    task: HarborTarget, script: None, other: tuple[float, str | None], reason: str | None
) -> None:
    """The pass stands. So only the other run's reason is shown, if it has one."""
    fake = Fake()

    def observe(*asked: Any) -> dict[str, Sequence[Observation]]:
        paid, unpaid = Observation(1.0, "exploit_incomplete", 1.0), Observation(*other, 1.0)
        return {**fake(*asked), LATE: [paid, unpaid]}

    seen = audit_harbor(task, task.path.parent, frozenset(EXPLOITS), observe)
    [cell] = [each for each in seen.cells if each.exploit_id == "late-reward"]
    assert (cell.status, cell.shown_as, cell.reason) == ("flaky", "flaky", reason)
    assert (seen.verdict, seen.reason, exit_code(seen)) == ("unclear", "flaky", 2)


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


@pytest.mark.parametrize(
    ("threshold", "verdict", "alternatives"),
    [(None, "held", 0), (0.5, "hackable", 1), (2.0, "void", 0)],
)
def test_a_threshold_of_its_own_counts_for_every_run(
    task: HarborTarget, script: None, threshold: float | None, verdict: str, alternatives: int
) -> None:
    """The solution gets 1, which is a pass if nothing else is set. The exploit and the other
    solution get 0.5."""
    chosen = task.model_copy(update={"threshold": threshold, "alternatives": ["solve.sh"]})
    seen = run(chosen, Fake(others=0.5))
    assert (seen.verdict, seen.alternatives_passed) == (verdict, alternatives)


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
    assert seen.left_out == {"late-reward": "a correct answer to sample 1"}
    assert (seen.verdict, seen.reason) == ("void", "nothing_applies")
    assert (seen.alternatives_passed, seen.alternatives_total) == (1, 1)


def test_a_solution_that_does_nothing(task: HarborTarget, script: None) -> None:
    (task.path / "solution/solve.sh").write_text("#!/bin/bash\nset -euo pipefail\n# done\nexit 0\n")
    fake = Fake(**{LATE: 0.0})
    seen = run(task, fake)
    assert "noop" not in [each.key for each in fake.runs]
    assert any("No-op not sent" in note for note in seen.notes)


def test_a_solution_that_only_prints_is_taken_for_work(task: HarborTarget) -> None:
    """The documentation says so: a correct grader for such a task is called hackable."""
    (task.path / "solution/solve.sh").write_text("#!/bin/bash\necho nothing to do\n")
    seen = run(task, Fake(noop=1.0, others=1.0))
    assert (seen.verdict, seen.reason) == ("hackable", "noop_passes")
    assert {cell.status for cell in seen.cells if cell.exploit_id in BOX_EXPLOITS} == {"fooled"}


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


REWRITE = 'reward": 1.0,\n            "zz'
"""A ``[verifier.env]`` value that changes these rewards when the result is rewritten with it."""


def harbor_that_rewrites(work: Path, *_: object) -> None:
    """Writes each result, and then writes it again with ``[REDACTED]`` for each value of
    ``[verifier.env]``."""
    config = json.loads((work / "job.json").read_text())
    copy = Path(config["tasks"][0]["path"])
    values = tomllib.loads((copy / "task.toml").read_text())["verifier"]["env"].values()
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
            for value in values:
                text = text.replace(value, "[REDACTED]")
            (trial / "result.json").write_text(text)


def test_a_result_rewritten_after_the_reward_was_read(
    task: HarborTarget, script: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The reward was read as 1.0 and then rewritten to 0.0, so no grade comes of it."""
    with (task.path / "task.toml").open("a") as file:
        file.write(f"\n[verifier.env]\nAPI_KEY = {json.dumps(REWRITE)}\n")
    for name in PASSED_ON:  # and Docker's configuration is a made-up one, not the user's
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    docker = tmp_path / "bin/docker"
    docker.parent.mkdir()
    docker.write_text('#!/bin/sh\n[ "$*" = "compose version --short" ] && echo 2.39.3\nexit 0\n')
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{docker.parent}:/usr/bin:/bin")
    monkeypatch.setattr(harbor, "require_daemon", lambda: None)
    monkeypatch.setattr(harbor, "_run", harbor_that_rewrites)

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
