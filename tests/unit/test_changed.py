"""Which targets a set of changed files selects, for ``--changed-only`` auditing."""

from pathlib import Path

from graderaudit.changed import changed_targets
from graderaudit.config import Config, load_config

CONFIG = """
[[reward]]
id = "alpha"
call = "rewards:score"
root = "graders/alpha"
style = "score"
samples = "samples/alpha.jsonl"
surface = "function"
requirements = "reqs.txt"

[[reward]]
id = "beta"
call = "rewards:score"
root = "graders/beta"
style = "score"
samples = "samples/beta.jsonl"
surface = "function"

[[harbor]]
id = "task-one"
path = "tasks/task-one"
"""


def build(tmp_path: Path, *, harbor: str = "tasks/task-one") -> tuple[Config, Path]:
    for name in ("graders/alpha", "graders/beta", "samples", harbor):
        (tmp_path / name).mkdir(parents=True, exist_ok=True)
    (tmp_path / "graders/alpha/g.py").write_text("def score(text): ...\n")
    (tmp_path / "graders/beta/g.py").write_text("def score(text): ...\n")
    (tmp_path / "samples/alpha.jsonl").write_text('{"prompt": "p", "reference": "r"}\n')
    (tmp_path / "samples/beta.jsonl").write_text('{"prompt": "p", "reference": "r"}\n')
    (tmp_path / "reqs.txt").write_text("")
    (tmp_path / harbor / "task.toml").write_text('name = "t"\n')
    config_file = tmp_path / "graderaudit.toml"
    config_file.write_text(CONFIG.replace("tasks/task-one", harbor))
    return load_config(config_file), config_file


def at(tmp_path: Path, *names: str) -> list[str]:
    return [str(tmp_path / name) for name in names]


def test_a_file_under_a_reward_root_selects_that_target(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "graders/alpha/g.py")) == ["alpha"]


def test_a_targets_samples_file_selects_that_target(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "samples/beta.jsonl")) == ["beta"]


def test_a_file_in_a_harbor_task_selects_that_task(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "tasks/task-one/task.toml")) == ["task-one"]


def test_a_change_to_requirements_selects_all(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    assert set(changed_targets(config, at(tmp_path, "reqs.txt"))) == {"alpha", "beta", "task-one"}


def test_a_change_to_the_config_selects_all(tmp_path: Path) -> None:
    config, config_file = build(tmp_path)
    got = changed_targets(config, [str(config_file)], shared_paths=[config_file])
    assert set(got) == {"alpha", "beta", "task-one"}


def test_a_change_to_the_baseline_selects_all(tmp_path: Path) -> None:
    config, config_file = build(tmp_path)
    baseline = tmp_path / "baseline.json"
    got = changed_targets(config, [str(baseline)], shared_paths=[config_file, baseline])
    assert set(got) == {"alpha", "beta", "task-one"}


def test_an_unrelated_file_selects_none(tmp_path: Path) -> None:
    config, config_file = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "README.md"), shared_paths=[config_file]) == []


def test_no_changes_select_none(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    assert changed_targets(config, []) == []


def test_a_renamed_task_is_selected_by_its_new_path(tmp_path: Path) -> None:
    config, _ = build(tmp_path, harbor="tasks/renamed")
    assert changed_targets(config, at(tmp_path, "tasks/renamed/task.toml")) == ["task-one"]
    # Its old path, no longer in the config, selects nothing.
    assert changed_targets(config, at(tmp_path, "tasks/task-one/task.toml")) == []


def test_several_changes_select_in_config_order(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    got = changed_targets(
        config, at(tmp_path, "tasks/task-one/x", "graders/beta/g.py", "graders/alpha/g.py")
    )
    assert got == ["alpha", "beta", "task-one"]
