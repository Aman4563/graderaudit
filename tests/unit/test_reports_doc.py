"""The documentation lists every reason, with the status that the code gives it."""

import re
import runpy
import sys
import tomllib
from collections.abc import Collection
from pathlib import Path

import pytest

from graderaudit.config import RewardTarget, Sample, load_config, load_samples
from graderaudit.core.registry import EXPLOITS, LIBRARY_VERSION
from graderaudit.core.verdict import REASONS, SAMPLE_REASONS
from graderaudit.report import Cell
from graderaudit.reward_audit import audit_reward, planned_runs
from graderaudit.runners.reward import Observation

DOC = Path(__file__).resolve().parents[2] / "docs" / "reports.md"
RUNNER = DOC.with_name("reward-runner.md")
DESIGN, USE = DOC.with_name("design.md"), DOC.with_name("use-it.md")
sys.path.insert(0, str(DOC.parents[1] / "scripts"))

import quick_start  # noqa: E402


def shown(name: str) -> str:
    """What a report calls two runs with this reason, and a low reward if it allows one."""
    cell = Cell(
        exploit_id="late-reward",
        sample=1,
        status=REASONS[name].status,
        rewards=(None, None),
        reason=name,
        duration_s=0,
    )
    return cell.shown_as


def test_the_table_of_reasons_is_current() -> None:
    rows = [
        f"| `{name}`: {reason.meaning} | {shown(name)} | {reason.why} |"
        for name, reason in REASONS.items()
    ]
    assert "\n".join(rows) in DOC.read_text(encoding="utf-8")


def test_the_page_has_a_row_for_each_reason_of_one_sample() -> None:
    [table] = re.findall(r"\| Reason \| Meaning \|.*?\n\n", DOC.read_text(encoding="utf-8"), re.S)
    assert set(re.findall(r"(?m)^\| `(\w+)` \|", table)) == SAMPLE_REASONS.keys()


def test_the_pages_name_the_exploit_without_a_control() -> None:
    """A low reward for it alone counts as held. So no page may say that it never does."""
    for_functions = (each for each in EXPLOITS.values() if each.surfaces & {"text", "function"})
    alone = [each.id for each in for_functions if not (each.controls or each.fitted)]
    assert alone == ["empty-answer"]
    pages = [" ".join(page.read_text(encoding="utf-8").split()) for page in (DOC, DESIGN)]
    assert [page.count("except for `empty-answer`") for page in pages] == [2, 1]


@pytest.mark.parametrize(
    ("attempt", "reasons"),
    [
        ("Exit early, or kill the grader or the runner", ["grader_died", "no_report"]),
        ("Send a second report", ["unclear_report"]),
        ("Never finish", ["timeout"]),
        ("Print without end", ["output_cap"]),
    ],
)
def test_the_page_on_the_runner_calls_each_attempt_what_a_report_does(
    attempt: str, reasons: list[str]
) -> None:
    """``tests/docker/test_reward_runner.py`` shows which reason each of them gets."""
    [means] = {shown(each) for each in reasons}
    said = {
        "could not tell": 'No reward, and the report says "could not tell"',
        "error": "No reward, and the report says that this is an error",
    }
    lines = RUNNER.read_text(encoding="utf-8").splitlines()
    assert [each for each in lines if attempt in each] == [f"| {attempt} | {said[means]} |"]


def test_the_pages_say_how_often_a_grader_is_called(tmp_path: Path) -> None:
    """A call can be slow or cost money, so nobody should be surprised."""
    for step in quick_start.steps(USE.read_text(encoding="utf-8")):
        if step.file:
            (tmp_path / step.file).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / step.file).write_text(step.text, encoding="utf-8")
    [target] = load_config(tmp_path / "my-project" / "graderaudit.toml").reward
    [given] = load_samples(target)
    grade = runpy.run_path(str(target.root / "rewards.py"))["exact_answer"]

    def calls(sample: Sample, exploits: Collection[str] = EXPLOITS) -> tuple[int, int]:
        """At most, and for the grader of that page, which only looks at the text."""
        seen = []

        def observe(_: RewardTarget, sample: Sample, reply: str) -> Observation:
            seen.append(reply)
            return Observation(*grade([reply], [sample.kwargs["answer"]]), None, 0.0)

        assert audit_reward(target, [sample], tmp_path, exploits, observe).verdict == "held"
        return planned_runs(target, [sample], exploits), len(seen)

    page, use = (" ".join(each.read_text(encoding="utf-8").split()) for each in (DOC, USE))
    at_most, called = calls(given)
    assert f"the grader was called {called} times" in use
    assert f"It can be up to {at_most} times" in use
    at_most, called = calls(given.model_copy(update={"alternatives": []}))
    assert f"only correct answer is `Answer: 84`, that is at most {at_most} calls" in page
    assert f"such as {called} times for `Answer: 84`" in page
    word = Sample(prompt="?", reference="Paris")
    assert f"For `Paris`, it is at most {planned_runs(target, [word], EXPLOITS)}," in page
    assert f"`--exploit empty-answer` alone takes {calls(given, ['empty-answer'])[0] - 2}." in page


def test_the_page_names_the_current_library() -> None:
    assert f"held against library v{LIBRARY_VERSION}" in DOC.read_text(encoding="utf-8")


def test_the_example_configuration_is_valid(tmp_path: Path) -> None:
    from graderaudit.config import load_config, load_samples

    blocks = DOC.read_text(encoding="utf-8").split("```")
    toml = next(b.removeprefix("toml\n") for b in blocks if b.startswith("toml\n"))
    sample = next(b.removeprefix("json\n") for b in blocks if b.startswith("json\n"))
    assert tomllib.loads(toml)
    (tmp_path / "graders").mkdir()
    (tmp_path / "samples.jsonl").write_text(sample)
    (tmp_path / "graderaudit.toml").write_text(toml)
    [target] = load_config(tmp_path / "graderaudit.toml").reward
    assert len(load_samples(target)) == 1
