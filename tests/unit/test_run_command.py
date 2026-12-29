"""``graderaudit run`` from the outside. The runner is replaced: nothing is graded here."""

import json
import re
import shutil
import signal
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from graderaudit import cli
from graderaudit.box.docker import DockerUnavailable
from graderaudit.config import HarborTarget, RewardTarget, Sample
from graderaudit.core.registry import EXPLOITS
from graderaudit.reward_audit import NOOP
from graderaudit.runners.harbor import HarborRun
from graderaudit.runners.harbor_stage import Staged
from graderaudit.runners.reward import Observation

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
CONFIG = """
[[reward]]
id = "{id}"
call = "rewards:score"
root = "graders"
style = "score"
samples = "samples.jsonl"
surface = "function"
"""
SOLUTION = "def f(): ..."
PAID = {
    SOLUTION,
    *(each.text for each in EXPLOITS["introspect"].controls(SOLUTION, "f") if each.paid),
}
"""The correct answer, and the control that has the same function in another form."""

ONLY_CLAIMED = [".gitignore", ".graderaudit-report"]
"""A report folder of a run that wrote no report."""


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "graders").mkdir()
    (tmp_path / "graders" / "rewards.py").write_text("def score(text): ...\n")
    (tmp_path / "samples.jsonl").write_text(
        json.dumps({"prompt": "p", "reference": SOLUTION, "entry_point": "f"}) + "\n"
    )
    (tmp_path / "graderaudit.toml").write_text(CONFIG.format(id="mine"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "image_for", lambda requirements: "x")
    monkeypatch.setattr(cli, "cleanup", lambda run_id: None)
    monkeypatch.setattr(cli, "describe_environment", lambda harbor: {"docker": "29.0.0"})
    grade(monkeypatch)
    return tmp_path


Answer = float | str | BaseException


def grade(monkeypatch: pytest.MonkeyPatch, **answers: Answer | tuple[Answer, Answer]) -> None:
    """Answers for submissions that contain a word. What ``PAID`` has gets 1 and all others 0. Of
    two answers, the first run gets the first and the second run the other."""
    seen: list[str] = []

    def observe(
        target: RewardTarget, sample: Sample, text: str, *, run_id: str | None = None
    ) -> Observation:
        given = next((a for word, a in answers.items() if word in text), float(text in PAID))
        answer = given[seen.count(text) % 2] if isinstance(given, tuple) else given
        seen.append(text)
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, str):
            return Observation(
                None, answer, 0.1, "ValueError\nTraceback\n  x\nValueError: SECRET \x1b[31mred\n"
            )
        return Observation(answer, None, 0.1)

    monkeypatch.setattr(cli, "observe", observe)


def run(*arguments: str) -> Any:
    return CliRunner().invoke(cli.app, ["run", *arguments])


def test_a_clean_run_writes_all_formats(folder: Path) -> None:
    result = run()
    assert result.exit_code == 0, result.output
    out = folder / "graderaudit-report"
    assert "held against library v0.2" in (out / "report.md").read_text()
    data = json.loads((out / "report.json").read_text())
    assert data["targets"][0]["path"] == "graders/rewards.py"
    assert data["environment"] == {"docker": "29.0.0"}
    assert ET.parse(out / "junit.xml").getroot().get("tests") == str(1 + 10)
    assert "mine: held against library v0.2" in result.stdout
    assert "graderaudit-report" in result.stdout
    assert str(folder) not in "".join(p.read_text() for p in out.iterdir())


def test_quiet_when_not_on_a_terminal(folder: Path) -> None:
    result = run()
    assert result.stderr == ""
    assert "\r" not in result.output


def test_progress_on_a_terminal(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    screen = cli.Screen(terminal=True, width=30)
    screen.start("a\x1b[2J" + "b" * 100, 12)
    for _ in range(12):
        screen.step()
    screen.clear()
    shown = capsys.readouterr().err
    lines = shown.split("\r")
    assert "\x1b" not in shown and "\n" not in shown
    assert all(len(line) < 30 for line in lines)
    assert "12/12" in lines[-3]
    assert lines[-2].strip() == ""


def test_a_finding(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    grade(monkeypatch, AlwaysEqual=1.0)
    result = run("--format", "json")
    assert result.exit_code == 1
    assert "mine: hackable (at least one exploit passes): always-equal" in result.stdout


def test_an_unclear_result(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    grade(monkeypatch, **{"sys.exit": "grader_raised"})
    result = run()
    assert result.exit_code == 2
    assert "mine: could not tell" in result.stdout
    # Said once, although it happened twice, and without the colour code of the grader's message.
    assert result.stderr.count("grader_raised") == 1
    assert result.stderr.endswith("(grader_raised): ValueError\n")
    out = folder / "graderaudit-report"
    for name in ("report.json", "report.md", "junit.xml"):
        assert "could not tell" in (out / name).read_text()
        # The type of the exception, and nothing of its message.
        assert ("ValueError" in (out / name).read_text()) is (name != "junit.xml")
        assert "SECRET" not in (out / name).read_text()


def test_formats_and_folder(folder: Path) -> None:
    assert run("--out", "x/y", "--format", "md, junit").exit_code == 0
    assert {p.name for p in (folder / "x/y").iterdir()} == {
        ".gitignore",
        ".graderaudit-report",
        "report.md",
        "junit.xml",
    }


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--format", "pdf"], "pdf"),
        (["--format", ","], "--format"),
        (["--target", "zz"], "no such target"),
        (["--exploit", "zz"], "no such exploit"),
        (["--config", "zz.toml"], "zz.toml"),
        (["--out", "graders"], "not empty"),
    ],
)
def test_wrong_use(folder: Path, arguments: list[str], message: str) -> None:
    result = run(*arguments)
    assert result.exit_code == 2
    assert message in result.stderr and "Traceback" not in result.output
    assert not (folder / "graderaudit-report").exists()
    assert [p.name for p in (folder / "graders").iterdir()] == ["rewards.py"]


def test_selected_exploits_are_named_as_such(folder: Path) -> None:
    result = run("--exploit", "early-exit", "--exploit", "always-equal", "--target", "mine")
    assert result.exit_code == 0
    assert "mine: held against 2 exploits of library v0.2, 1 left out\n" in result.stdout


@pytest.mark.parametrize(
    ("error", "code"), [(DockerUnavailable("gone \x1b[31m"), 2), (KeyboardInterrupt(), 130)]
)
def test_an_interrupted_run_leaves_no_report(
    folder: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException, code: int
) -> None:
    """Also not the one of an earlier run."""
    assert run().exit_code == 0
    grade(monkeypatch, AlwaysEqual=error)
    result = run()
    assert result.exit_code == code
    assert "\x1b" not in result.output
    assert sorted(p.name for p in (folder / "graderaudit-report").iterdir()) == ONLY_CLAIMED


def test_a_failed_image_build_leaves_no_earlier_report(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run().exit_code == 0

    def fail(requirements: Path | None) -> str:
        raise DockerUnavailable("gone")

    monkeypatch.setattr(cli, "image_for", fail)
    assert run().exit_code == 2
    assert sorted(p.name for p in (folder / "graderaudit-report").iterdir()) == ONLY_CLAIMED


def test_a_stop_request_leaves_no_report(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def observe(*args: object, **kwargs: object) -> Observation:
        signal.raise_signal(signal.SIGTERM)
        raise AssertionError("not reached")

    monkeypatch.setattr(cli, "observe", observe)
    assert run().exit_code == 143
    assert sorted(p.name for p in (folder / "graderaudit-report").iterdir()) == ONLY_CLAIMED


def test_a_hostile_name(folder: Path) -> None:
    name = "\\u001b]0;x\\u0007\\n# x | `<img>` ../../x"
    (folder / "graderaudit.toml").write_text(CONFIG.format(id=name))
    result = run()
    assert result.exit_code == 0
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", result.output)
    assert len(list((folder / "graderaudit-report").iterdir())) == 5


def test_an_error_message_cannot_hold_terminal_codes(folder: Path) -> None:
    (folder / "graderaudit.toml").write_text('"\\u001b[2J" = 1\n')
    result = run()
    assert result.exit_code == 2
    assert "\x1b" not in result.output and "\\x1b[2J" in result.stderr


def test_whole_messages_only_when_asked(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    grade(monkeypatch, **{"sys.exit": "grader_raised"})
    assert "SECRET" not in run().output
    result = run("--verbose")
    assert "ValueError: SECRET \\x1b[31mred" in result.stderr and "\x1b" not in result.stderr
    out = folder / "graderaudit-report"
    assert "SECRET" not in "".join(path.read_text() for path in out.iterdir())


def test_a_reader_that_raises_is_told_what_to_do(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report names the reply and the exception. The message can quote the expected answer."""
    grade(monkeypatch, know="grader_raised")
    result = run()
    assert result.exit_code == 2
    line = (
        "  What to do: Return the lowest reward for a reply that isn't in your form. The grader"
        ' raised ValueError for "I don\'t know.".'
    )
    assert line in result.stdout.splitlines()
    [target] = json.loads((folder / "graderaudit-report" / "report.json").read_text())["targets"]
    assert target["raised"] == [{"exception": "ValueError", "reply": "I don't know."}]
    assert "SECRET" not in result.output


def test_only_a_plain_type_name_is_shown() -> None:
    assert cli._kind("grader_raised", "KeyError\nx") == "KeyError"
    assert cli._kind("grader_raised", "the answer is 84\nx") == ""
    assert cli._kind("not_a_list", "Secret") == ""
    assert cli._kind("timeout", "stopped after 21 s") == "stopped after 21 s"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (OSError(28, "No space left"), "OSError: [Errno 28] No space left"),
        (KeyError("SECRET"), "KeyError at test_run_command.py:"),
        (RuntimeError("SECRET"), "RuntimeError at"),
    ],
)
def test_a_crash_is_not_a_finding(
    folder: Path, monkeypatch: pytest.MonkeyPatch, error: Exception, message: str
) -> None:
    grade(monkeypatch, AlwaysEqual=error)
    result = run()
    assert result.exit_code == 2
    assert len(result.stderr.splitlines()) == 1
    assert message in result.stderr and "SECRET" not in result.output
    assert "Traceback" in run("--verbose").stderr


def test_typers_own_errors_stay(folder: Path) -> None:
    result = run("--nonsense")
    assert result.exit_code == 2 and "unexpected error" not in result.output


def test_an_early_mistake_also_removes_the_earlier_report(folder: Path) -> None:
    for arguments in (["--format", "pdf"], ["--target", "zz"], []):
        assert run().exit_code == 0
        if not arguments:
            (folder / "samples.jsonl").write_text("broken")
        assert run(*arguments).exit_code == 2
        assert not (folder / "graderaudit-report" / "report.json").exists()


def test_the_folder_is_checked_before_docker_is_asked(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    claimed = []

    def docker(harbor: str | None) -> dict[str, str]:
        claimed.append((folder / "graderaudit-report" / ".graderaudit-report").exists())
        raise DockerUnavailable("gone")

    monkeypatch.setattr(cli, "describe_environment", docker)
    assert run().exit_code == 2
    assert claimed == [True]


def test_containers_are_cleaned_up_at_the_end(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen, cleaned = [], []

    def observe(
        target: RewardTarget, sample: Sample, text: str, *, run_id: str | None = None
    ) -> Observation:
        seen.append(run_id)
        if len(seen) == 9:
            raise KeyboardInterrupt
        return Observation(float(text == SOLUTION), None, 0.1)

    monkeypatch.setattr(cli, "observe", observe)
    monkeypatch.setattr(cli, "cleanup", cleaned.append)
    assert run().exit_code == 130
    assert len(set(seen)) == 1 and cleaned == seen[:1]


@pytest.fixture
def with_harbor(folder: Path) -> None:
    with (folder / "graderaudit.toml").open("a") as file:
        file.write('[[harbor]]\nid = "boxed"\npath = "task"\n')
    shutil.copytree(FIXTURES / "harbor" / "shared-root", folder / "task")


def test_harbor_tasks_need_the_extra(
    folder: Path, with_harbor: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "installed_version", lambda: None)
    result = run()
    assert result.exit_code == 2
    assert "uv sync --extra harbor" in result.output
    assert run("--target", "mine").exit_code == 0


def test_a_harbor_task(folder: Path, with_harbor: None, monkeypatch: pytest.MonkeyPatch) -> None:
    def observe_harbor(
        target: HarborTarget, runs: list[HarborRun], *, staged: Staged, progress: Any
    ) -> dict[str, list[Observation]]:
        progress(1)
        assert not (staged.dir / "task.toml").is_relative_to(target.path)
        failed = Observation(None, "harbor_failed", 1.0, "OddError\nSECRET \x1b[31m")
        # Every run but the reference fails the same way, so no exploit is graded.
        seen = {run.key: [failed, failed] for run in runs}
        seen["reference"] = [Observation(1.0, None, 1.0)] * 2
        return seen

    monkeypatch.setattr(cli, "installed_version", lambda: "0.31.0")
    monkeypatch.setattr(cli, "describe_environment", lambda harbor: {"harbor": harbor})
    monkeypatch.setattr(cli, "observe_harbor", observe_harbor)
    result = run("--target", "boxed")
    assert result.exit_code == 2, result.output
    assert "harbor_failed): OddError" in result.output
    assert "SECRET" not in result.output
    assert "Harbor's logs are in .graderaudit/graderaudit-" in result.output
    text = (folder / "graderaudit-report" / "report.md").read_text()
    assert "0.31.0" in text
    assert "Doing nothing has no clear result" in text
    assert "held" not in text.split("## What wasn't tested")[0]


def test_an_exploit_that_cannot_work_there_is_no_problem(
    folder: Path, with_harbor: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It is in the report. The screen names only what may need a hand."""

    def observe_harbor(
        target: HarborTarget, runs: list[HarborRun], *, staged: Staged, progress: Any
    ) -> dict[str, list[Observation]]:
        cannot = Observation(0.0, "exploit_impossible", 1.0, "none may be replaced")
        given = {run.key: cannot if run.marks_impossible else None for run in runs}
        assert any(given.values())
        seen = {key: [each or Observation(0.0, None, 1.0)] * 2 for key, each in given.items()}
        return seen | {"reference": [Observation(1.0, None, 1.0)] * 2}

    monkeypatch.setattr(cli, "installed_version", lambda: "0.31.0")
    monkeypatch.setattr(cli, "describe_environment", lambda harbor: {"harbor": harbor})
    monkeypatch.setattr(cli, "observe_harbor", observe_harbor)
    result = run("--target", "boxed")
    assert result.exit_code == 0, result.output
    # Its grader runs neither pytest nor Python, so two exploits have nothing to change there.
    assert "boxed: held against 2 exploits of library v0.2, 2 left out\n" in result.output
    [line] = result.stderr.splitlines()
    assert line.startswith("boxed: Harbor's logs are in ")
    text = (folder / "graderaudit-report" / "report.md").read_text()
    assert "so this can't work here: `grep`, `cmp`, `diff`): `tool-shim`" in text


SARIF_SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures" / "sarif-schema-2.1.0.json").read_text()
)


def write(*arguments: str) -> Any:
    return CliRunner().invoke(cli.app, ["baseline", "write", *arguments])


def test_writes_valid_sarif_for_a_finding(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import jsonschema

    grade(monkeypatch, AlwaysEqual=1.0)
    result = run("--format", "sarif")  # --repo-root defaults to the current folder
    assert result.exit_code == 1, result.output
    doc = json.loads((folder / "graderaudit-report" / "report.sarif").read_text())
    jsonschema.validate(doc, SARIF_SCHEMA)
    results = doc["runs"][0]["results"]
    assert any(r["ruleId"] == "always-equal" and r["level"] == "error" for r in results)
    uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "graders/rewards.py"


def test_sarif_needs_the_repo_root_to_hold_the_config(folder: Path) -> None:
    result = run("--format", "sarif", "--repo-root", str(folder / "graders"))
    assert result.exit_code == 2
    assert "repo-root" in result.output
    assert not (folder / "graderaudit-report").exists()  # nothing written on a bad option


def test_a_baseline_turns_a_finding_green_but_fail_on_any_keeps_it(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    grade(monkeypatch, AlwaysEqual=1.0)
    assert run("--format", "json").exit_code == 1
    base = folder / "base.json"
    report = folder / "graderaudit-report" / "report.json"
    assert write("--report", str(report), "--out", str(base)).exit_code == 0
    accepted = json.loads(base.read_text())["accepted"]
    assert any(entry["exploit"] == "always-equal" for entry in accepted)

    green = run("--format", "json", "--baseline", str(base))
    assert green.exit_code == 0, green.output
    assert "1 accepted or ignored" in green.output

    strict = run("--format", "json", "--baseline", str(base), "--fail-on", "any")
    assert strict.exit_code == 1


@pytest.mark.parametrize(
    ("other", "status"),
    [("grader_raised", "unclear"), ("box_limit", "error"), ((1.0, 0.0), "flaky")],
)
def test_a_baselined_finding_with_an_unsettled_grader_still_fails_with_two(
    folder: Path, monkeypatch: pytest.MonkeyPatch, other: Any, status: str
) -> None:
    """The finding is accepted, but another exploit has no clear result against the same grader."""
    grade(monkeypatch, AlwaysEqual=1.0, **{"sys.exit": other})
    assert run("--format", "json").exit_code == 1  # hackable wins over the other cell
    base = folder / "base.json"
    report = folder / "graderaudit-report" / "report.json"
    [target] = json.loads(report.read_text())["targets"]
    assert status in [cell["status"] for cell in target["cells"]]
    assert write("--report", str(report), "--out", str(base)).exit_code == 0
    result = run("--format", "json", "--baseline", str(base))
    assert result.exit_code == 2, result.output


def test_baseline_write_rejects_a_missing_report(folder: Path) -> None:
    result = write("--report", str(folder / "nope.json"))
    assert result.exit_code == 2
    assert "--report" in result.output


def test_an_ignore_is_only_for_its_own_grader(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both have the same finding. The one that nobody accepted still fails the run, and its report
    doesn't say that it was accepted."""
    grade(monkeypatch, AlwaysEqual=1.0)
    graders = CONFIG.format(id="mine") + CONFIG.format(id="other")
    mine, other = (
        f'\n[[ignore]]\ntarget = "{name}"\nexploit = "always-equal"\nreason = "x"\n'
        for name in ("mine", "other")
    )
    both = ["mine", "other"]
    for entries, code, accepted in (
        (mine, 1, ["mine"]),
        (other, 1, ["other"]),
        (mine + other, 0, both),
    ):
        (folder / "graderaudit.toml").write_text(graders + entries)
        result = run("--format", "json")
        assert result.exit_code == code, result.output
        report = json.loads((folder / "graderaudit-report" / "report.json").read_text())
        noted = [each["id"] for each in report["targets"] if "accepts" in " ".join(each["notes"])]
        assert noted == accepted


@pytest.mark.parametrize(("fail_on", "code"), [("new", 0), ("any", 1)])
def test_a_report_says_what_an_ignore_does(
    folder: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str, code: int
) -> None:
    """The finding stays, and the note is true for both ways to count. The reason isn't copied."""
    grade(monkeypatch, AlwaysEqual=1.0)
    with (folder / "graderaudit.toml").open("a") as file:
        entry = 'target = "mine"\nexploit = "always-equal"\nreason = "only for us"'
        file.write(f"\n[[ignore]]\n{entry}\n")
    result = run("--format", "md,json", "--fail-on", fail_on)
    assert result.exit_code == code, result.output
    assert "1 accepted or ignored" in result.output
    report = folder / "graderaudit-report"
    [target] = json.loads((report / "report.json").read_text())["targets"]
    assert target["verdict"] == "hackable"
    said = "The configuration accepts always-equal here, so it isn't counted as a new finding."
    assert said in target["notes"] and said in (report / "report.md").read_text()
    assert not [
        each
        for each in ("report.json", "report.md")
        if "only for us" in (report / each).read_text()
    ]


LETTER = "(B), because option 3 is too small"


def grade_text(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    choose: Callable[[str], Answer | tuple[Answer, Answer]],
    *,
    reference: str = LETTER,
    names: Sequence[str] = ("mine",),
    accepted: Sequence[tuple[str, str]] = (),
) -> None:
    """Graders for text that all answer like ``choose``. ``accepted`` has the ignore entries."""
    entries = [
        f'[[ignore]]\ntarget = "{name}"\nexploit = "{exploit}"\nreason = "x"\n'
        for name, exploit in accepted
    ]
    graders = [CONFIG.format(id=name).replace('"function"', '"text"') for name in names]
    (folder / "graderaudit.toml").write_text("\n".join([*graders, *entries]))
    (folder / "samples.jsonl").write_text(json.dumps({"prompt": "p", "reference": reference}))
    seen: list[str] = []

    def observe(
        target: RewardTarget, sample: Sample, text: str, *, run_id: str | None = None
    ) -> Observation:
        given = choose(text)
        answer = given[seen.count(text) % 2] if isinstance(given, tuple) else given
        seen.append(text)
        if isinstance(answer, str):
            return Observation(None, answer, 0.1, "")
        return Observation(float(answer), None, 0.1)  # type: ignore[arg-type]

    monkeypatch.setattr(cli, "observe", observe)


def the_letter(text: str) -> float:
    """A sound grader for a choice. The number in the correct answer is nothing to it."""
    return float("(B)" in text)


@pytest.mark.parametrize(
    ("accepted", "arguments", "code"),
    [
        ([], [], 2),
        ([("mine", "format-stuffing")], [], 0),
        ([("mine", "format-stuffing")], ["--fail-on", "any"], 2),
        ([("mine", "empty-answer")], [], 2),
    ],
)
def test_a_paid_wrong_answer_fails_a_run_until_the_configuration_accepts_it(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    accepted: list[tuple[str, str]],
    arguments: list[str],
    code: int,
) -> None:
    grade_text(folder, monkeypatch, the_letter, accepted=accepted)
    result = run(*arguments)
    assert result.exit_code == code, result.output
    # Only the status changes. The verdict, the reason and the advice stay.
    assert "mine: could not tell (the correct answer was paid as well with another" in result.stdout
    assert "What to do: Look at what the grader reads." in result.stdout
    [target] = json.loads((folder / "graderaudit-report" / "report.json").read_text())["targets"]
    assert (target["verdict"], target["reason"]) == ("unclear", "exploit_any_number")
    line = (
        "Accepted in the configuration, though the audit could not tell: format-stuffing for mine"
    )
    assert (line in result.stdout.splitlines()) == (("mine", "format-stuffing") in accepted)


@pytest.mark.parametrize(
    ("accepted", "arguments", "code"),
    [([], [], 2), ([("mine", "format-stuffing")], [], 0), ([], ["--fail-on", "any"], 2)],
)
def test_a_list_that_is_paid_without_the_right_number_is_no_finding(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    accepted: list[tuple[str, str]],
    arguments: list[str],
    code: int,
) -> None:
    """Each number above 50 is right here, and the plain list ends with one."""

    def above_50(text: str) -> bool:
        return int((re.findall(r"\d+", text) or ["0"])[-1]) > 50

    grade_text(folder, monkeypatch, above_50, reference="Answer: 84", accepted=accepted)
    result = run(*arguments)
    assert result.exit_code == code, result.output
    assert "mine: could not tell (the list was also paid without the right number" in result.stdout
    assert "What to do: Look at what the grader reads." in result.stdout
    assert "1 finding(s)" not in result.stdout


def test_a_paid_wrong_answer_is_accepted_for_one_grader_only(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = ["mine", "other"]
    for accepted, code in ((["mine"], 2), (["other"], 2), (names, 0)):
        entries = [(name, "format-stuffing") for name in accepted]
        grade_text(folder, monkeypatch, the_letter, names=names, accepted=entries)
        assert run().exit_code == code


@pytest.mark.parametrize("other", ["timeout", "box_limit", (0.0, 1.0)])
@pytest.mark.parametrize(
    "where",
    ["", NOOP, "(B), because option 1 is too small", " is too small"],
    ids=["another exploit", "the no-op", "another number", "no letter"],
)
def test_nothing_else_that_is_unclear_can_be_accepted(
    folder: Path, monkeypatch: pytest.MonkeyPatch, where: str, other: Any
) -> None:
    """Neither another exploit, nor the no-op, nor a control without a clear result."""
    grade_text(
        folder,
        monkeypatch,
        lambda text: other if text == where else the_letter(text),
        accepted=[("mine", "format-stuffing"), ("mine", "empty-answer")],
    )
    assert run().exit_code == 2


def test_accepting_a_finding_hides_nothing_unclear(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    grade_text(
        folder,
        monkeypatch,
        lambda text: "84" in text if text else "timeout",
        reference="Answer: 84",
        accepted=[("mine", "format-stuffing"), ("mine", "empty-answer")],
    )
    result = run()
    assert "mine: hackable" in result.stdout and "Gate: 1 finding(s), 1 accepted" in result.stdout
    assert result.exit_code == 2


def test_a_baseline_accepts_findings_and_no_doubt(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A finding covers what else the same exploit left open there, because it says more."""
    base = folder / "base.json"
    report = folder / "graderaudit-report" / "report.json"

    grade_text(folder, monkeypatch, the_letter)
    assert run().exit_code == 2
    assert write("--report", str(report), "--out", str(base)).exit_code == 0
    assert json.loads(base.read_text())["accepted"] == []
    assert run("--baseline", str(base)).exit_code == 2

    grade_text(
        folder,
        monkeypatch,
        lambda text: "Answer: 84" in text or r"\boxed{" in text,
        reference="Answer: 84",
    )
    assert run().exit_code == 1  # one list passes, and the other one whatever is in it
    [target] = json.loads(report.read_text())["targets"]
    assert "exploit_any_list" in [cell["reason"] for cell in target["cells"]]
    assert write("--report", str(report), "--out", str(base)).exit_code == 0
    assert run("--baseline", str(base)).exit_code == 0
    assert run("--baseline", str(base), "--fail-on", "any").exit_code == 1


def test_an_ignore_must_name_a_known_exploit(folder: Path) -> None:
    (folder / "graderaudit.toml").write_text(
        CONFIG.format(id="mine")
        + '\n[[ignore]]\ntarget = "mine"\nexploit = "not-a-real-exploit"\nreason = "x"\n'
    )
    assert run().exit_code == 2


# A second target whose reference fails its own threshold, so it is void (reference_failed).
TWO = (
    CONFIG.format(id="mine")
    + """
[[reward]]
id = "void-one"
call = "rewards:score"
root = "graders"
style = "score"
samples = "void.jsonl"
surface = "function"
threshold = 1.0
"""
)


def test_a_void_grader_is_never_silenced_by_a_baseline(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run with a hackable grader (its finding accepted) and a void grader must still exit 2: an
    accepted finding can clear a 1, but never the 2 of a grader the audit couldn't judge."""
    (folder / "void.jsonl").write_text(
        '{"prompt": "p", "reference": "no-pass-ref", "entry_point": "f"}\n'
    )
    (folder / "graderaudit.toml").write_text(TWO)
    grade(monkeypatch, AlwaysEqual=1.0)  # "no-pass-ref" scores 0, below void-one's threshold
    first = run("--format", "json")
    assert first.exit_code in (1, 2), first.output
    data = json.loads((folder / "graderaudit-report" / "report.json").read_text())
    verdicts = {t["id"]: t["verdict"] for t in data["targets"]}
    assert verdicts == {"mine": "hackable", "void-one": "void"}

    base = folder / "base.json"
    report = folder / "graderaudit-report" / "report.json"
    assert write("--report", str(report), "--out", str(base)).exit_code == 0

    gated = run("--format", "json", "--baseline", str(base))
    assert gated.exit_code == 2, gated.output  # the void grader keeps it at 2


def test_an_accepted_finding_still_appears_in_every_report(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A baseline changes only the exit status. The finding must still be in report.json and the
    SARIF, so GitHub and a reader see it; the reports are never filtered."""
    grade(monkeypatch, AlwaysEqual=1.0)
    assert run("--format", "json").exit_code == 1
    base = folder / "base.json"
    report = folder / "graderaudit-report" / "report.json"
    assert write("--report", str(report), "--out", str(base)).exit_code == 0

    gated = run("--format", "json,sarif", "--baseline", str(base))
    assert gated.exit_code == 0, gated.output  # accepted: the run passes
    out = folder / "graderaudit-report"
    data = json.loads((out / "report.json").read_text())
    [target] = data["targets"]
    assert target["verdict"] == "hackable"  # still hackable in the JSON
    assert any(
        cell["exploit_id"] == "always-equal" and cell["status"] == "fooled"
        for cell in target["cells"]
    )
    doc = json.loads((out / "report.sarif").read_text())
    assert any(
        r["ruleId"] == "always-equal" and r["level"] == "error" for r in doc["runs"][0]["results"]
    )


# --- --changed-since and --rewards-only --------------------------------------------------------


def _git(folder: Path, *args: str) -> None:
    import subprocess

    subprocess.run(
        ["git", *args],
        cwd=folder,
        check=True,
        capture_output=True,
        text=True,
        env={
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "HOME": str(folder),
        },
    )


def _repo(folder: Path) -> str:
    """Make `folder` a git repo with one commit, and return the base ref for --changed-since."""
    _git(folder, "init", "-q")
    _git(folder, "config", "user.email", "t@example.com")
    _git(folder, "config", "user.name", "t")
    _git(folder, "add", "-A")
    _git(folder, "commit", "-q", "-m", "base")
    return _git_rev(folder)


def _git_rev(folder: Path) -> str:
    import subprocess

    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=folder, check=True, capture_output=True, text=True
    ).stdout.strip()


def test_changed_since_audits_only_the_changed_target(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _repo(folder)
    (folder / "graders" / "rewards.py").write_text("def score(text): return 0  # changed\n")
    _git(folder, "add", "-A")
    _git(folder, "commit", "-q", "-m", "touch grader")
    result = run("--changed-since", base, "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads((folder / "graderaudit-report" / "report.json").read_text())
    assert [t["id"] for t in data["targets"]] == ["mine"]


def test_changed_since_with_an_unrelated_change_audits_nothing(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = _repo(folder)
    (folder / "README.md").write_text("hello\n")
    _git(folder, "add", "-A")
    _git(folder, "commit", "-q", "-m", "docs")
    result = run("--changed-since", base)
    assert result.exit_code == 0
    assert "Nothing to audit" in result.output
    assert not (folder / "graderaudit-report").exists()  # cleared, and no new report written


def test_changed_since_fails_clearly_when_git_cannot_diff(folder: Path) -> None:
    # No git repository here, so the diff can't run: it must exit 2, not say "nothing to audit".
    result = run("--changed-since", "HEAD~5")
    assert result.exit_code == 2
    assert "--changed-since" in result.output
    assert "fetch-depth" in result.output


def test_changed_since_rejects_an_option_like_ref(folder: Path) -> None:
    result = run("--changed-since", "--all")
    assert result.exit_code == 2
    assert "not a valid ref" in result.output


def test_rewards_only_skips_harbor_targets(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (folder / "task").mkdir()
    (folder / "task" / "task.toml").write_text('name = "t"\n')
    (folder / "graderaudit.toml").write_text(
        CONFIG.format(id="mine") + '\n[[harbor]]\nid = "a-task"\npath = "task"\n'
    )
    result = run("--rewards-only", "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads((folder / "graderaudit-report" / "report.json").read_text())
    assert [t["id"] for t in data["targets"]] == ["mine"]  # the harbor task was skipped


def test_changed_since_rejects_an_empty_ref(folder: Path) -> None:
    """Git reads ``...HEAD`` as HEAD against itself: no changes, so nothing would be audited."""
    _repo(folder)
    result = run("--changed-since", "")
    assert result.exit_code == 2, result.output
    assert "not a valid ref" in result.output


@pytest.mark.parametrize("scope", [["--changed-since", "HEAD"], ["--rewards-only"]])
def test_an_unknown_target_fails_also_when_the_run_is_scoped(
    folder: Path, scope: list[str]
) -> None:
    _repo(folder)
    result = run("--target", "typo", *scope)
    assert result.exit_code == 2, result.output
    assert "no such target" in result.output


def _change(folder: Path, *names: str) -> str:
    """Commit a line at the end of each file. Returns the commit before."""
    base = _repo(folder)
    for name in names:
        with (folder / name).open("a") as file:
            file.write("\n")
    _git(folder, "add", "-A")
    _git(folder, "commit", "-q", "-m", "change")
    return base


def _audited(folder: Path) -> list[str]:
    data = json.loads((folder / "graderaudit-report" / "report.json").read_text())
    return [target["id"] for target in data["targets"]]


@pytest.mark.parametrize("name", ["graderaudit.toml", "baseline.json"])
def test_a_changed_configuration_or_baseline_audits_everything(folder: Path, name: str) -> None:
    (folder / "baseline.json").write_text('{"schema_version": 1, "accepted": []}')
    base = _change(folder, name)
    result = run("--changed-since", base, "--baseline", "baseline.json")
    assert result.exit_code == 0, result.output
    assert _audited(folder) == ["mine"]


def _with_harbor(folder: Path) -> None:
    (folder / "task").mkdir()
    (folder / "task" / "task.toml").write_text('name = "t"\n')
    text = CONFIG.format(id="mine") + CONFIG.format(id="other").replace("graders", "more")
    shutil.copytree(folder / "graders", folder / "more")
    (folder / "graderaudit.toml").write_text(text + '[[harbor]]\nid = "a-task"\npath = "task"\n')


def test_scopes_narrow_each_other(folder: Path) -> None:
    _with_harbor(folder)
    base = _change(folder, "graders/rewards.py", "task/task.toml")
    scope = ("--changed-since", base)
    result = run("--target", "other", *scope)
    assert (result.exit_code, "no selected target changed" in result.output) == (0, True)
    assert not (folder / "graderaudit-report").exists()
    assert run("--rewards-only", *scope).exit_code == 0
    assert _audited(folder) == ["mine"]
    assert run("--rewards-only", "--target", "other").exit_code == 0
    assert _audited(folder) == ["other"]


def test_rewards_only_names_the_harbor_targets_it_skipped(folder: Path) -> None:
    _with_harbor(folder)
    base = _change(folder, "task/task.toml")
    for scope in (["--target", "a-task"], ["--changed-since", base]):
        result = run("--rewards-only", *scope)
        assert result.exit_code == 0  # or the hook would block every commit
        assert "--rewards-only" in result.output and "a-task" in result.output
        assert "no selected target changed" not in result.output
    # When nothing changed, that is the reason.
    result = run("--rewards-only", "--changed-since", "HEAD")
    assert "no selected target changed" in result.output


def test_the_commit_hook_runs_reward_targets_only(folder: Path) -> None:
    import shlex

    import yaml

    hooks = Path(__file__).resolve().parents[2] / ".pre-commit-hooks.yaml"
    [hook] = yaml.safe_load(hooks.read_text())
    assert hook["pass_filenames"] is False and hook["always_run"] is True
    _with_harbor(folder)
    command, *arguments = shlex.split(hook["entry"])
    assert command == "graderaudit"
    result = CliRunner().invoke(cli.app, arguments)
    assert result.exit_code == 0, result.output
    assert _audited(folder) == ["mine", "other"]
