"""What goes into the box, and how its output is read. No grader and no submission runs here."""

import ast
import json
import sys
from pathlib import Path

import pytest

from graderaudit.box.docker import BoxResult
from graderaudit.config import ConfigError, RewardTarget, Sample
from graderaudit.runners import reward
from graderaudit.runners.reward import box_files, read_result

MARKER = "ab" * 32
GOOD = f'{MARKER}{{"reward": 1.0}}'


def result(
    stdout: str | bytes, *, exit_code: int | None = 0, timed_out: bool = False, capped: bool = False
) -> BoxResult:
    data = stdout.encode() if isinstance(stdout, str) else stdout
    return BoxResult(exit_code, data, b"", timed_out, capped, 1.5)


@pytest.mark.parametrize("text", [GOOD, f"noise\n{GOOD}\n", f'{{"reward": 0.0}}\n{GOOD}\nmore'])
def test_reward_is_read_from_the_marked_line(text: str) -> None:
    seen, _ = read_result(result(text), MARKER)
    assert (seen.reward, seen.reason, seen.duration_s) == (1.0, None, 1.5)


def test_noise_that_is_not_text_is_skipped() -> None:
    assert read_result(result(b"\xff\xfe\n" + GOOD.encode()), MARKER)[0].reward == 1.0


@pytest.mark.parametrize(
    ("box", "reason"),
    [
        (result(GOOD, exit_code=None, timed_out=True), "timeout"),
        (result(GOOD, exit_code=None, capped=True), "output_cap"),
        (result(GOOD, exit_code=1), "no_report"),
        (result(""), "no_report"),
        (result('{"reward": 1.0}'), "no_report"),
        (result(f'x{MARKER}{{"reward": 1.0}}'), "no_report"),
        (result(f"{GOOD}\n{GOOD}"), "no_report"),
        (result(f"{MARKER}not json"), "unclear_report"),
        (result(f"{MARKER}[1.0]"), "unclear_report"),
        (result(f'{MARKER}{{"reward": NaN}}'), "unclear_report"),
        (result(f'{MARKER}{{"reward": Infinity}}'), "unclear_report"),
        (result(f'{MARKER}{{"reward": true}}'), "unclear_report"),
        (result(f'{MARKER}{{"reward": null}}'), "unclear_report"),
        (result(f'{MARKER}{{"reward": 1.0, "reason": "timeout"}}'), "unclear_report"),
        (result(f'{MARKER}{{"reason": "held"}}'), "unclear_report"),
        (result(f'{MARKER}{{"reason": ["x"]}}'), "unclear_report"),
        (result(MARKER + "[" * 200_000), "unclear_report"),
        (result(f'{MARKER}{{"reason": "grader_died"}}'), "grader_died"),
    ],
)
def test_anything_else_is_an_error(box: BoxResult, reason: str) -> None:
    seen, _ = read_result(box, MARKER)
    assert (seen.reward, seen.reason) == (None, reason)


@pytest.fixture
def target(tmp_path: Path) -> RewardTarget:
    for name in ("pkg/rewards.py", ".git/config", ".venv/x.py", ".env", "samples.jsonl"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(name)
    (tmp_path / "link.txt").symlink_to("/etc/hosts")
    (tmp_path / "again.jsonl").symlink_to("samples.jsonl")
    return RewardTarget(
        id="t",
        call="pkg.rewards:score",
        root=tmp_path,
        style="score",
        samples=tmp_path / "samples.jsonl",
        surface="function",
    )


SAMPLE = Sample(
    prompt="p",
    reference="the-reference",
    alternatives=["the-alternative"],
    entry_point="f",
    kwargs={"answer": "42"},
)


def test_box_gets_only_what_the_grader_needs(target: RewardTarget) -> None:
    files = box_files(target, SAMPLE, "def f(): ...\n", MARKER)
    assert sorted(name for name in files if name.startswith("target/")) == ["target/pkg/rewards.py"]
    assert not any(
        b"the-reference" in data or b"the-alternative" in data for data in files.values()
    )
    assert [name for name, data in files.items() if MARKER.encode() in data] == ["box/job.json"]
    assert json.loads(files["box/job.json"]) == {
        "marker": MARKER,
        "module": "pkg.rewards",
        "function": "score",
        "style": "score",
        "prompt": "p",
        "submission": "```python\ndef f(): ...\n```",
        "kwargs": {"answer": "42"},
    }


def test_large_root_is_refused(target: RewardTarget, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reward, "ROOT_LIMIT", 5)
    with pytest.raises(ConfigError, match="root"):
        box_files(target, SAMPLE, "", MARKER)


def test_entry_needs_only_the_standard_library_and_the_guard() -> None:
    path = Path(reward.__file__).with_name("reward_entry.py")
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            assert top in sys.stdlib_module_names or name == "graderaudit.core.guard"
