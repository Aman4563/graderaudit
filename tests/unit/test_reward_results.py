"""What goes into the box, and how its output is read. No grader and no submission runs here."""

import ast
import json
import os
import sys
from pathlib import Path

import pytest

from graderaudit.box.docker import BoxResult, DockerUnavailable
from graderaudit.config import ConfigError, RewardTarget, Sample, load_config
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
        (result(f'{MARKER}{{"reason": "box_limit"}}'), "box_limit"),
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


def shared_root(folder: Path, first: str, second: str) -> list[RewardTarget]:
    """Two targets with one root, which also holds the samples of both."""
    root = folder / "root"
    root.mkdir()
    (root / "rewards.py").write_text("")
    for name in ("a", "b"):
        (root / f"{name}.jsonl").write_text(f"answers of {name}")
    (folder / "link.jsonl").symlink_to(root / "b.jsonl")
    os.link(root / "b.jsonl", root / "copy.jsonl")
    lines = [
        f'[[reward]]\nid = "{name}"\ncall = "rewards:score"\nroot = "root"\nstyle = "score"\n'
        f'samples = "{samples}"\nsurface = "text"\n'
        for name, samples in (("a", first), ("b", second))
    ]
    (folder / "graderaudit.toml").write_text("\n".join(lines))
    return load_config(folder / "graderaudit.toml").reward


@pytest.mark.parametrize("second", ["root/b.jsonl", "link.jsonl", "root/../root/b.jsonl"])
def test_no_box_gets_the_samples_of_any_target(tmp_path: Path, second: str) -> None:
    """A hard link to a samples file is that file too."""
    for target in shared_root(tmp_path, "root/a.jsonl", second):
        files = box_files(target, SAMPLE, "", MARKER)
        assert [n for n in files if n.startswith("target/")] == ["target/rewards.py"]
        assert not any(b"answers of" in data for data in files.values())


def test_losing_docker_is_not_the_graders_fault(
    target: RewardTarget, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client ends with an error then, just as a box does whose runner was killed."""

    def gone() -> None:
        raise DockerUnavailable("gone")

    monkeypatch.setattr(reward, "image_for", lambda requirements: "x")
    monkeypatch.setattr(reward, "require_daemon", gone)
    monkeypatch.setattr(reward, "run_box", lambda *args, **kwargs: result("", exit_code=1))
    with pytest.raises(DockerUnavailable):
        reward.observe(target, SAMPLE, "")
    monkeypatch.setattr(reward, "run_box", lambda *args, **kwargs: result(""))
    assert reward.observe(target, SAMPLE, "").reason == "no_report"


def test_letter_case_does_not_let_samples_in(tmp_path: Path) -> None:
    (tmp_path / "probe").touch()
    if not (tmp_path / "PROBE").exists():
        pytest.skip("this disk tells upper case from lower case")
    for target in shared_root(tmp_path, "root/A.JSONL", "ROOT/B.jsonl"):
        files = box_files(target, SAMPLE, "", MARKER)
        assert [n for n in files if n.startswith("target/")] == ["target/rewards.py"]


def test_samples_that_vanished_stop_the_run(tmp_path: Path) -> None:
    """Without the file, nothing says which one to leave out."""
    [target, other] = shared_root(tmp_path, "root/a.jsonl", "link.jsonl")
    other.samples.unlink()
    with pytest.raises(ConfigError, match=r"link\.jsonl"):
        box_files(target, SAMPLE, "", MARKER)


def test_large_root_outside_the_config_folder_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared, project = tmp_path / "shared", tmp_path / "project"
    shared.mkdir()
    project.mkdir()
    (shared / "rewards.py").write_text("# long enough")
    (shared / "samples.jsonl").write_text("{}")
    (shared / "requirements.txt").write_text("")
    (project / "graderaudit.toml").write_text(
        '[[reward]]\nid = "a"\ncall = "rewards:score"\nroot = "../shared"\nstyle = "score"\n'
        'samples = "../shared/samples.jsonl"\nrequirements = "../shared/requirements.txt"\n'
        'surface = "text"\n'
    )
    [target] = load_config(project / "graderaudit.toml").reward
    assert "target/rewards.py" in box_files(target, SAMPLE, "", MARKER)
    monkeypatch.setattr(reward, "ROOT_LIMIT", 5)
    with pytest.raises(ConfigError) as caught:
        box_files(target, SAMPLE, "", MARKER)
    assert str(shared.resolve()) in str(caught.value)
    assert ".." not in str(caught.value)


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


def test_the_targets_time_limit_is_used(
    target: RewardTarget, monkeypatch: pytest.MonkeyPatch
) -> None:
    used = []

    def run_box(*args: object, timeout_s: float, **kwargs: object) -> BoxResult:
        used.append(timeout_s)
        return result("")

    monkeypatch.setattr(reward, "image_for", lambda requirements: "x")
    monkeypatch.setattr(reward, "run_box", run_box)
    for given in (target, target.model_copy(update={"timeout_s": 90.0})):
        reward.observe(given, SAMPLE, "")
    assert used == [20.0, 90.0]


@pytest.mark.parametrize("name", ["pkg/rewards.py", "pkg"])
def test_what_cannot_be_read_is_the_configurations_fault(target: RewardTarget, name: str) -> None:
    """Also a folder: without its files, the grader would seem broken."""
    path = target.root / name
    mode = path.stat().st_mode
    path.chmod(0)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("this user can read everything")
        with pytest.raises(ConfigError, match=r"t: root: .*pkg"):
            box_files(target, SAMPLE, "", MARKER)
    finally:
        path.chmod(mode)
