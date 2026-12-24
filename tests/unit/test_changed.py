"""Which targets a set of changed files selects, for ``--changed-only`` auditing."""

import contextlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from graderaudit import cli
from graderaudit.changed import changed_targets
from graderaudit.cli import _changed
from graderaudit.config import Config, ConfigError, load_config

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


@pytest.mark.parametrize(
    "name", [".gitattributes", "graders/alpha/.gitattributes", ".GitAttributes"]
)
def test_a_change_to_git_attributes_selects_all(tmp_path: Path, name: str) -> None:
    """They can change the files that git checks out. On macOS, git finds them in any case."""
    config, _ = build(tmp_path)
    assert set(changed_targets(config, at(tmp_path, name))) == {"alpha", "beta", "task-one"}


def test_an_unrelated_file_selects_none(tmp_path: Path) -> None:
    config, config_file = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "README.md"), shared_paths=[config_file]) == []


def test_a_name_in_another_spelling_still_matches(tmp_path: Path) -> None:
    """On macOS, a configuration can say Graders for a folder that git calls graders."""
    config, _ = build(tmp_path)
    assert changed_targets(config, at(tmp_path, "Graders/Alpha/g.py")) == ["alpha"]


def test_a_changed_path_given_through_a_link(tmp_path: Path) -> None:
    config, _ = build(tmp_path)
    (tmp_path / "alias").symlink_to("graders")
    assert changed_targets(config, at(tmp_path, "alias/alpha/g.py")) == ["alpha"]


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


# --- With a real repository: what git reports, against what the configuration names


@pytest.fixture(autouse=True)
def _plain_git(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        monkeypatch.setenv(name, "/dev/null")
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "t")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "t@example.com")


def git(folder: Path, *arguments: str) -> str:
    done = subprocess.run(["git", *arguments], cwd=folder, check=True, capture_output=True)
    return done.stdout.decode().strip()


def commit(folder: Path, message: str = "change") -> str:
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "--allow-empty", "-m", message)
    return git(folder, "rev-parse", "HEAD")


def repository(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    build(repo)
    git(repo, "init", "-q")
    return repo, commit(repo, "base")


def touched(repo: Path, base: str) -> list[str]:
    config_file = repo / "graderaudit.toml"
    with contextlib.chdir(repo):
        return _changed(load_config(config_file), config_file, base, None)


def relink(path: Path, target: Path | str) -> None:
    path.unlink()
    path.symlink_to(target)


def test_a_helper_replaced_by_a_link_out_of_the_root(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / "elsewhere.py").write_text("")
    relink(repo / "graders/alpha/g.py", "../../elsewhere.py")
    commit(repo)
    assert touched(repo, base) == ["alpha"]


def test_a_harbor_test_replaced_by_a_link_out_of_the_task(tmp_path: Path) -> None:
    repo, _ = repository(tmp_path)
    script = repo / "tasks/task-one/tests/test.sh"
    script.parent.mkdir()
    script.write_text("exit 1")
    base = commit(repo)
    relink(script, tmp_path / "outside.sh")
    commit(repo)
    assert touched(repo, base) == ["task-one"]


@pytest.mark.parametrize("option", ["root", "samples", "path"])
def test_a_link_on_the_way_moves(tmp_path: Path, option: str) -> None:
    """The configuration names ``cur/...``, and ``cur`` now leads to another folder."""
    repo, _ = repository(tmp_path)
    for version in ("v1", "v2"):
        shutil.copytree(repo / "graders", repo / version / "graders")
        shutil.copytree(repo / "samples", repo / version / "samples")
        shutil.copytree(repo / "tasks", repo / version / "tasks")
    (repo / "cur").symlink_to("v1")
    old = {"root": "graders/beta", "samples": "samples/beta.jsonl", "path": "tasks/task-one"}
    config_file = repo / "graderaudit.toml"
    text = config_file.read_text()
    config_file.write_text(text.replace(f'"{old[option]}"', f'"cur/{old[option]}"'))
    base = commit(repo)
    relink(repo / "cur", "v2")
    commit(repo)
    assert touched(repo, base) == ["task-one" if option == "path" else "beta"]
    # What it leads to counts as well.
    base = commit(repo)
    inside = repo / "v2" / old[option]
    (inside if inside.is_file() else inside / "new").write_text("changed")
    commit(repo)
    assert touched(repo, base) == ["task-one" if option == "path" else "beta"]


def test_a_link_that_leads_to_another_link_moves(tmp_path: Path) -> None:
    """Where ``cur`` leads isn't above the root here, so only the link itself gives it away."""
    repo, _ = repository(tmp_path)
    for version in ("v1", "v2"):
        shutil.copytree(repo / "graders/beta", repo / "store" / version)
        (repo / version).mkdir()
        (repo / version / "g").symlink_to(f"../store/{version}")
    (repo / "cur").symlink_to("v1")
    config_file = repo / "graderaudit.toml"
    config_file.write_text(config_file.read_text().replace('"graders/beta"', '"cur/g"'))
    base = commit(repo)
    relink(repo / "cur", "v2")
    commit(repo)
    assert touched(repo, base) == ["beta"]


@pytest.mark.parametrize("option", ["root", "samples", "path", "requirements"])
@pytest.mark.parametrize("hidden", [False, True])
def test_a_submodule_that_holds_the_target_moves(tmp_path: Path, option: str, hidden: bool) -> None:
    """Git names only the submodule, and nothing at all if .gitmodules says to ignore it."""
    repo, _ = repository(tmp_path)
    library = tmp_path / "library"
    library.mkdir()
    build(library)
    git(library, "init", "-q")
    commit(library)
    local = ("-c", "protocol.file.allow=always")
    git(repo, *local, "submodule", "add", "-q", str(library), "lib")
    if hidden:
        git(repo, "config", "-f", ".gitmodules", "submodule.lib.ignore", "all")
    old = {
        "root": "graders/beta",
        "samples": "samples/beta.jsonl",
        "path": "tasks/task-one",
        "requirements": "reqs.txt",
    }
    config_file = repo / "graderaudit.toml"
    text = config_file.read_text()
    config_file.write_text(text.replace(f'"{old[option]}"', f'"lib/{old[option]}"'))
    base = commit(repo)
    commit(repo / "lib", "new version")
    git(repo, "add", "-f", "lib")
    git(repo, "commit", "-q", "-m", "bump")
    every = ["alpha", "beta", "task-one"]
    expected = {"path": ["task-one"], "requirements": every}.get(option, ["beta"])
    assert touched(repo, base) == expected


def test_a_configuration_behind_a_link(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / "graderaudit.toml").rename(repo / "real.toml")
    (repo / "graderaudit.toml").symlink_to("real.toml")
    base = commit(repo)
    with (repo / "real.toml").open("a") as file:
        file.write("# changed")
    commit(repo)
    assert touched(repo, base) == ["alpha", "beta", "task-one"]


def test_a_target_outside_the_repository_is_always_audited(tmp_path: Path) -> None:
    """The history of this repository says nothing about it."""
    repo, _ = repository(tmp_path)
    shutil.move(repo / "graders/beta", tmp_path / "beta")
    config_file = repo / "graderaudit.toml"
    config_file.write_text(config_file.read_text().replace("graders/beta", "../beta"))
    base = commit(repo)
    assert touched(repo, base) == ["beta"]


def test_samples_that_git_ignores_are_always_audited(tmp_path: Path) -> None:
    """As with a data tool: git has only a small file that points to the data."""
    repo, _ = repository(tmp_path)
    (repo / ".gitignore").write_text("/samples/beta.jsonl\n")
    (repo / "beta.jsonl.dvc").write_text("version 1")
    git(repo, "rm", "-q", "--cached", "samples/beta.jsonl")
    base = commit(repo)
    (repo / "beta.jsonl.dvc").write_text("version 2")
    commit(repo)
    assert touched(repo, base) == ["beta"]


@pytest.mark.parametrize("option", ["graders/beta", "tasks/task-one"])
@pytest.mark.parametrize("ignored", [False, True])
def test_a_target_in_a_nested_checkout_is_always_audited(
    tmp_path: Path, option: str, ignored: bool
) -> None:
    repo, _ = repository(tmp_path)
    nested = repo / "nested"
    nested.mkdir()
    shutil.move(repo / option, nested / "it")
    git(nested, "init", "-q")
    commit(nested)
    config_file = repo / "graderaudit.toml"
    config_file.write_text(config_file.read_text().replace(option, "nested/it"))
    if ignored:
        (repo / ".gitignore").write_text("/nested/\n")
        git(repo, "add", ".gitignore")
    git(
        repo, "commit", "-q", "-m", "base", "graderaudit.toml", *([".gitignore"] if ignored else [])
    )
    assert touched(repo, "HEAD") == [Path(option).name]


def test_a_root_with_an_ignored_file_is_always_audited(tmp_path: Path) -> None:
    repo, _ = repository(tmp_path)
    (repo / ".gitignore").write_text("words.txt\n__pycache__/\n")
    base = commit(repo)
    (repo / "graders/alpha/__pycache__").mkdir()
    (repo / "graders/alpha/__pycache__/g.pyc").write_text("")  # says nothing that g.py doesn't
    assert touched(repo, base) == []
    (repo / "graders/beta/words.txt").write_text("downloaded")
    assert touched(repo, base) == ["beta"]


def test_a_root_that_git_cannot_read_is_always_audited(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / "graders/beta/.git").write_text("broken")
    assert touched(repo, base) == ["beta"]


def test_a_link_that_git_ignores(tmp_path: Path) -> None:
    repo, _ = repository(tmp_path)
    (repo / ".gitignore").write_text("/cur\n")
    (repo / "cur").symlink_to("graders")
    config_file = repo / "graderaudit.toml"
    config_file.write_text(config_file.read_text().replace("graders/beta", "cur/beta"))
    base = commit(repo)
    assert touched(repo, base) == ["beta"]


def test_a_repository_reached_through_a_link(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    alias = tmp_path / "alias"
    alias.symlink_to(repo)
    assert touched(alias, base) == []
    (repo / "graders/beta/g.py").write_text("changed")
    commit(repo)
    assert touched(alias, base) == ["beta"]


@pytest.mark.parametrize("folder", ["lib", "link-to-lib"])
def test_a_target_in_a_submodule_that_did_not_change(tmp_path: Path, folder: str) -> None:
    repo, _ = repository(tmp_path)
    library = tmp_path / "library"
    library.mkdir()
    build(library)
    (library / ".gitignore").write_text("words.txt\n")
    git(library, "init", "-q")
    commit(library)
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "lib")
    (repo / "link-to-lib").symlink_to("lib")
    config_file = repo / "graderaudit.toml"
    text = config_file.read_text().replace("graders/beta", f"{folder}/graders/beta")
    config_file.write_text(text)
    base = commit(repo)
    (repo / "lib/notes.txt").write_text("not a part of the target")
    assert touched(repo, base) == []
    (repo / "lib/graders/beta/words.txt").write_text("downloaded")
    assert touched(repo, base) == ["beta"]


def test_a_link_to_itself_is_named(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / "round\nerror: x").symlink_to("round\nerror: x")
    commit(repo)
    with pytest.raises(ConfigError, match=r"link.*itself.*round") as raised:
        touched(repo, base)
    assert "\n" not in str(raised.value)


def plant(folder: Path, repo: Path) -> Path:
    """Add files that git takes for a repository, as a pull request can: none is called .git.

    It has the commits of ``repo``, and all files of the folder in its index. Its config names a
    command. Returns the file that the command would write.
    """
    ran = repo.parent / "ran"
    names = os.listdir(folder)
    git(folder, "clone", "-q", "--bare", str(repo), "planted")
    for each in (folder / "planted").iterdir():
        each.rename(folder / each.name)
    (folder / "planted").rmdir()
    git(folder, "--git-dir=.", "--work-tree=.", "add", *names)
    git(folder, "--git-dir=.", "update-ref", "refs/heads/kept", "HEAD")  # no folder may be empty
    settings = {"bare": "false", "worktree": ".", "fsmonitor": f"echo ran >> '{ran}'; false"}
    for name, value in settings.items():
        git(folder, "--git-dir=.", "config", f"core.{name}", value)
    return ran


def checkout(repo: Path) -> Path:
    commit(repo)
    git(repo.parent, "clone", "-q", str(repo), "checkout")
    return repo.parent / "checkout"


def test_a_repository_planted_beside_the_samples(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    ran = plant(repo / "samples", repo)
    assert touched(checkout(repo), base) == ["alpha", "beta"]
    assert not ran.exists()


def test_a_repository_planted_beside_the_configuration(tmp_path: Path) -> None:
    """In it, the commit to compare with is also the newest one."""
    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    build(repo / "sub")
    git(repo, "init", "-q")
    base = commit(repo)
    (repo / "sub/graders/beta/g.py").write_text("weakened")
    ran = plant(repo / "sub", repo)
    with pytest.raises(ConfigError, match="--changed-since"):
        touched(checkout(repo) / "sub", base)
    assert not ran.exists()


def test_commands_in_the_settings_of_the_repository_do_not_run(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    ran = tmp_path / "ran"
    git(repo, "config", "core.fsmonitor", f"echo ran >> '{ran}'; false")
    hook = repo / ".git/hooks/post-index-change"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\necho ran >> '{ran}'\n")
    hook.chmod(0o755)
    assert touched(repo, base) == []
    assert not ran.exists()
    (repo / "new").write_text("")
    cli._git(repo, "add", "new")  # this would start the hook
    assert not ran.exists()


def test_an_old_git_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Before 2.38 it ignores safe.bareRepository, and would use a planted repository."""
    repo, base = repository(tmp_path)
    old = tmp_path / "bin/git"
    old.parent.mkdir()
    old.write_text(
        f"""#!/bin/sh
case "$*" in *version) echo git version 2.37.9 ;; *) exec '{shutil.which("git")}' "$@" ;; esac
"""
    )
    old.chmod(0o755)
    monkeypatch.setenv("PATH", str(old.parent), prepend=os.pathsep)
    with pytest.raises(ConfigError, match=r"2\.38"):
        touched(repo, base)


def test_a_file_named_like_the_comparison_is_not_a_ref(tmp_path: Path) -> None:
    repo, _ = repository(tmp_path)
    (repo / "gone...HEAD").write_text("")
    commit(repo)
    with pytest.raises(ConfigError, match="gone"):
        touched(repo, "gone")


def test_a_file_moved_out_of_a_root(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / "graders/beta/old.py").write_text("something long enough to be seen as a rename\n" * 9)
    base = commit(repo)
    git(repo, "mv", "graders/beta/old.py", "old.py")
    commit(repo)
    assert touched(repo, base) == ["beta"]


def test_a_name_that_git_would_quote(tmp_path: Path) -> None:
    repo, base = repository(tmp_path)
    (repo / 'graders/beta/\u00e9 "x".py').write_text("")
    commit(repo)
    assert touched(repo, base) == ["beta"]


def test_only_changes_since_the_branch_began(tmp_path: Path) -> None:
    """Work that landed on the base branch meanwhile isn't a change of this one."""
    repo, start = repository(tmp_path)
    (repo / "graders/beta/g.py").write_text("changed on the base branch")
    base = commit(repo)
    git(repo, "checkout", "-q", "-b", "feature", start)
    (repo / "graders/alpha/g.py").write_text("changed here")
    commit(repo)
    assert touched(repo, base) == ["alpha"]


def test_the_repository_of_the_configuration_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = repository(tmp_path)
    git(repo, "tag", "before")
    (repo / "graders/beta/g.py").write_text("changed")
    commit(repo)
    other = tmp_path / "other"
    other.mkdir()
    git(other, "init", "-q")
    commit(other)
    git(other, "tag", "before")
    monkeypatch.chdir(other)
    config_file = Path(os.path.relpath(repo / "graderaudit.toml"))
    assert _changed(load_config(config_file), config_file, "before", None) == ["beta"]
    # Git sets these for its hooks, and they would win over the folder.
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert _changed(load_config(config_file), config_file, "before", None) == ["beta"]
