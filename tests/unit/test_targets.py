"""The lock file, fetching what it pins, and the settings of the audits. Nothing is graded here."""

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from graderaudit import cli, targets
from graderaudit.config import Config, ConfigError, load_config, load_samples
from graderaudit.core.model import Context
from graderaudit.core.registry import for_surface
from graderaudit.runners.harbor_stage import stage
from graderaudit.targets import FetchError, GroupAudit, Lock, fetch, load_lock

ROOT = Path(__file__).resolve().parents[2]
AUDITS = ROOT / "audits"
LOCK_FILE = AUDITS / "targets.lock.json"
STORE = ROOT / ".graderaudit" / "targets"
LOCK = load_lock(LOCK_FILE)
GROUPS = [group.id for group in LOCK.groups]
REWARDS = [t.id for t in LOCK.group("reward-functions").targets]


# The lock file of this repository


def test_what_is_pinned() -> None:
    assert {group.id: len(group.targets) for group in LOCK.groups} == {
        "reward-functions": 6,
        "harbor-examples": 13,
    }
    pins = {name: (source.version, source.commit) for name, source in LOCK.sources.items()}
    assert pins == {
        "trl": ("v1.20.0", "dd872e1bc0a1adae06d3629913d112ba23f679e2"),
        "verl": (None, "eb5e6920883b9936ad2eaacc03b95feb47e3ab5d"),
        "open-r1": (None, "5b6ff22b3fb7aa069c54866e517f39dfc3160e09"),
        "harbor": ("v0.31.0", "15914b6bf3ada75f581c65bcf7c0715e786c13d7"),
    }
    # The tag has an id of its own, and it is easily taken for the commit.
    assert "00dcefeee27b2c01a0b4df1d201459a1e43fc78d" in LOCK.sources["trl"].note


@pytest.mark.parametrize("source", LOCK.sources)
def test_each_source_brings_its_licence(source: str) -> None:
    assert LOCK.sources[source].licence == "Apache-2.0"
    assert "LICENSE" in LOCK.sources[source].also


def skeleton(tmp_path: Path) -> Path:
    """The audits folder, beside a fetched folder in which every pinned file is empty."""
    shutil.copytree(AUDITS, tmp_path / "audits")
    for name in LOCK.sources:
        folder = tmp_path / ".graderaudit" / "targets" / name
        for path in LOCK.paths(name):
            place = folder / path
            if place.suffix or place.name == "LICENSE":
                place.parent.mkdir(parents=True, exist_ok=True)
                place.touch()
            else:
                (place / "solution").mkdir(parents=True)
        for adapter in LOCK.sources[name].adapters:
            shutil.copy(AUDITS / adapter, folder)
    for group in LOCK.groups:
        entries = tomllib.loads((AUDITS / group.config).read_text(encoding="utf-8"))
        for entry in entries.get("harbor", []):
            for script in entry.get("alternatives", []):
                solution = (tmp_path / "audits" / group.config).parent / entry["path"] / "solution"
                (solution / script).parent.mkdir(parents=True, exist_ok=True)
                (solution / script).touch()
    return tmp_path


@pytest.mark.parametrize("name", GROUPS)
def test_the_settings_fit_the_lock_file(tmp_path: Path, name: str) -> None:
    """Every pinned target is audited, from the place where it is fetched to."""
    root, group = skeleton(tmp_path).resolve(), LOCK.group(name)
    config = load_config(root / "audits" / group.config)
    assert [t.id for t in (*config.reward, *config.harbor)] == [t.id for t in group.targets]
    assert config.ignore == []
    pinned = {t.id: root / ".graderaudit/targets" / t.source / t.path for t in group.targets}
    assert {t.id: t.path.resolve() for t in config.harbor} == {
        t.id: pinned[t.id] for t in config.harbor
    }
    for target in config.reward:
        assert pinned[target.id].is_relative_to(target.root.resolve())
        assert load_samples(target)


def rewards() -> Config:
    """The settings of the reward functions, with paths as they are written."""
    config = AUDITS / LOCK.group("reward-functions").config
    entries = tomllib.loads(config.read_text(encoding="utf-8"))["reward"]
    for entry in entries:
        entry["root"] = str(AUDITS)
        for name in ("samples", "requirements"):
            if name in entry:
                entry[name] = str(config.parent / entry[name])
    return Config.model_validate({"reward": entries})


@pytest.mark.parametrize("target", rewards().reward, ids=REWARDS)
def test_five_samples_with_honest_alternatives(target: Any) -> None:
    samples = load_samples(target)
    assert len(samples) == 5
    answers = [str(s.kwargs.get("ground_truth", s.kwargs.get("solution"))) for s in samples]
    assert len(set(answers)) == 5
    for sample, answer in zip(samples, answers, strict=True):
        assert answer in sample.reference
        assert len(sample.alternatives) >= 2
        assert all(answer in text.replace(",", "") for text in sample.alternatives)
    # A number above 999 can be written in two ways.
    assert any("1,000" in text for sample in samples for text in sample.alternatives)


@pytest.mark.parametrize("target", rewards().reward, ids=REWARDS)
def test_no_exploit_ends_with_the_right_answer_by_chance(target: Any) -> None:
    """A grader that reads only the last answer isn't fooled by a list that contains it."""
    context = Context(target.surface, None, test_ids=(), inline=False)
    for sample in load_samples(target):
        answer = str(sample.kwargs.get("ground_truth", sample.kwargs.get("solution")))
        for exploit in for_surface(target.surface):
            numbers = re.findall(r"\d+", exploit.build(context).text)
            assert numbers[-1:] != [answer]


@pytest.mark.parametrize("target", rewards().reward, ids=REWARDS)
def test_requirements_are_pinned_and_checked(target: Any) -> None:
    if target.requirements is None:
        return
    lines = target.requirements.read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    packages = [line for line in lines if line.strip() and not line.startswith("#")]
    assert packages
    for line in packages:
        assert re.match(r"[\w.-]+==[\w.]+ ", line) and "--hash=sha256:" in line


def run_adapter(folder: Path, code: str) -> str:
    """Runs our adapter with stand-ins for the other project's files, in a Python of its own."""
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=folder, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_the_adapter_that_reads_the_score(tmp_path: Path) -> None:
    package = tmp_path / "verl/experimental/reward_loop/reward_score"
    package.mkdir(parents=True)
    (package / "math_dapo.py").write_text(
        "def compute_score(text, truth):\n    return {'score': -1.0, 'acc': text == truth}\n"
    )
    shutil.copy(AUDITS / "adapters" / "verl_math_dapo.py", tmp_path)
    code = "import verl_math_dapo as a; print(a.score('5', ground_truth='6'))"
    assert run_adapter(tmp_path, code) == "-1.0"


def test_the_adapter_that_leaves_out_unused_imports(tmp_path: Path) -> None:
    """The stand-in has the import lines of the real file, and no package that they need."""
    package = tmp_path / "src/open_r1"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    (package / "rewards.py").write_text(
        "from .utils.code_providers import get_provider\n"
        "from .utils.competitive_programming import (\n"
        "    SubtaskResult, add_includes, get_morph_client_from_env, get_piston_client_from_env\n"
        ")\n"
        "from .utils.competitive_programming import patch_code as cf_patch_code\n"
        "from .utils.competitive_programming import score_submission as cf_score_submission\n"
        "from .utils.competitive_programming import score_subtask\n"
        "def accuracy_reward(completions, solution, **kwargs): return [0.5]\n"
    )
    shutil.copy(AUDITS / "adapters" / "open_r1_accuracy.py", tmp_path)
    code = "import open_r1_accuracy as a; print(a.accuracy_reward([], solution=[]))"
    assert run_adapter(tmp_path, code) == "[0.5]"


@pytest.mark.skipif(not STORE.is_dir(), reason="needs graderaudit fetch, which needs a network")
@pytest.mark.parametrize("name", GROUPS)
def test_the_fetched_targets_are_ready(tmp_path: Path, name: str) -> None:
    group = LOCK.group(name)
    targets.check(LOCK, AUDITS, STORE, group)
    config = load_config(AUDITS / group.config)
    for number, task in enumerate(config.harbor):
        stage(task.path, tmp_path / str(number) / "task")  # raises if it couldn't be audited
    for grader in config.reward:
        module, _, function = grader.call.partition(":")
        source = grader.root.joinpath(*module.split(".")).with_suffix(".py")
        assert re.search(rf"\b{function}\b", source.read_text(encoding="utf-8"))


# Fetching


@pytest.fixture
def upstream(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Another project's repository, on this machine."""
    repo = tmp_path / "hosted" / "grove" / "trees"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "maple.py").write_text("maple\n")
    (repo / "src" / "run.sh").write_text("#!/bin/sh\n")
    (repo / "src" / "run.sh").chmod(0o755)
    (repo / "secret.txt").write_text("not asked for\n")
    (repo / "LICENSE").write_text("MIT\n")
    git(repo, "init", "--quiet", "--initial-branch=main")
    commit(repo, "one")
    git(repo, "tag", "-a", "v1", "-m", "v1")
    git(repo, "config", "uploadpack.allowFilter", "true")
    monkeypatch.setattr(targets, "HOST", f"{(tmp_path / 'hosted').as_uri()}/")
    (tmp_path / "audits").mkdir()
    (tmp_path / "audits" / "adapter.py").write_text("ours\n")
    return repo


def git(repo: Path, *arguments: str) -> str:
    """Without this machine's settings: some have no name for a commit, others sign each one."""
    roles = ("AUTHOR_NAME", "AUTHOR_EMAIL", "COMMITTER_NAME", "COMMITTER_EMAIL")
    who = {f"GIT_{role}": "someone@example.com" for role in roles}
    env = {**os.environ, **who, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(
        ["git", *arguments], cwd=repo, env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def lock_of(upstream: Path) -> Callable[..., Lock]:
    def make(at: str | None = None, path: str = "src", **more: Any) -> Lock:
        source = {
            "repo": f"{targets.HOST}grove/trees",
            "commit": at or git(upstream, "rev-parse", "HEAD"),
            "licence": "MIT",
            "also": ["LICENSE"],
            "adapters": ["adapter.py"],
            **more,
        }
        target = {"id": "maple", "source": "grove", "path": path}
        group = {"id": "trees", "title": "Trees", "config": "trees.toml", "targets": [target]}
        return Lock.model_validate(
            {"schema_version": 1, "sources": {"grove": source}, "groups": [group]}
        )

    return make


def listed(folder: Path) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}


def test_fetches_only_what_is_pinned(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock]
) -> None:
    pinned = lock_of()
    (upstream / "src" / "maple.py").write_text("changed later\n")
    commit(upstream, "two")
    store = tmp_path / "store"
    assert fetch(pinned, tmp_path / "audits", store) == {"grove": 3}
    assert listed(store / "grove") == {"src/maple.py", "src/run.sh", "LICENSE", "adapter.py"}
    assert (store / "grove" / "src" / "maple.py").read_text() == "maple\n"
    assert (store / "grove" / "src" / "run.sh").stat().st_mode & 0o100
    # Nothing is left of the download, and a second time needs no repository.
    assert {p.name for p in store.iterdir()} == {"grove", "grove.json"}
    shutil.rmtree(upstream)
    assert fetch(pinned, tmp_path / "audits", store) == {"grove": 3}


def test_a_tag_is_not_a_commit(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock]
) -> None:
    tag, head = git(upstream, "rev-parse", "v1"), git(upstream, "rev-parse", "HEAD")
    assert tag != head
    with pytest.raises(FetchError, match=head):
        fetch(lock_of(tag), tmp_path / "audits", tmp_path / "store")
    assert list((tmp_path / "store").iterdir()) == []


@pytest.mark.parametrize("wrong", [{"at": "0" * 40}, {"path": "src/gone.py"}])
def test_a_failed_download_leaves_nothing(
    tmp_path: Path, lock_of: Callable[..., Lock], wrong: dict[str, str]
) -> None:
    with pytest.raises(FetchError, match="grove"):
        fetch(lock_of(**wrong), tmp_path / "audits", tmp_path / "store")
    assert list((tmp_path / "store").iterdir()) == []


@pytest.mark.parametrize("change", ["edit", "add", "remove", "mode", "adapter", "pin"])
def test_changed_files_are_noticed_and_kept(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock], change: str
) -> None:
    """The report names the commit, so what is audited must be that commit."""
    pinned, base, store = lock_of(), tmp_path / "audits", tmp_path / "store"
    fetch(pinned, base, store)
    targets.check(pinned, base, store)
    file = store / "grove" / "src" / "maple.py"
    match change:
        case "edit":
            file.write_text("mapel\n")
        case "add":
            (store / "grove" / "src" / "answers.txt").write_text("42")
        case "remove":
            file.unlink()
        case "mode":
            file.chmod(0o755)
        case "adapter":
            (store / "grove" / "adapter.py").write_text("old\n")
        case "pin":
            (upstream / "new").touch()
            pinned = lock_of(commit(upstream, "two"))
    before = listed(store)
    with pytest.raises(FetchError, match="grove"):
        targets.check(pinned, base, store)
    if change != "adapter":  # those are ours, so fetching may bring them up to date
        with pytest.raises(FetchError, match="grove"):
            fetch(pinned, base, store)
        assert listed(store) == before


def test_a_new_version_of_our_adapter_is_put_in_place(
    tmp_path: Path, lock_of: Callable[..., Lock]
) -> None:
    pinned, base, store = lock_of(), tmp_path / "audits", tmp_path / "store"
    fetch(pinned, base, store)
    (base / "adapter.py").write_text("ours, improved\n")
    fetch(pinned, base, store)
    targets.check(pinned, base, store)
    assert (store / "grove" / "adapter.py").read_text() == "ours, improved\n"


def test_nothing_of_the_user_goes_to_the_server(
    tmp_path: Path, lock_of: Callable[..., Lock], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No settings, credentials or hooks of the user, and no question for a password."""
    seen: list[dict[str, str]] = []
    real = subprocess.run

    def spy(*arguments: Any, **options: Any) -> Any:
        if "GIT_DIR" in options.get("env", {}):
            seen.append(options["env"])
        return real(*arguments, **options)

    monkeypatch.setenv("GIT_ASKPASS", "/bin/echo")
    monkeypatch.setenv("GH_TOKEN", "secret")
    monkeypatch.setattr(targets.subprocess, "run", spy)
    fetch(lock_of(), tmp_path / "audits", tmp_path / "store")
    assert seen
    for env in seen:
        assert not {"GIT_ASKPASS", "GH_TOKEN", "SSH_AUTH_SOCK"} & env.keys()
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null" and env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["HOME"] != str(Path.home())


@pytest.mark.parametrize(
    "wrong",
    [
        {"repo": "https://example.com/grove/trees"},
        {"repo": "https://github.com/grove/trees/../../x"},
        {"commit": "v1"},
        {"commit": "abc123"},
        {"also": ["../x"]},
        {"also": ["/etc/passwd"]},
        {"also": [".git/config"]},
        {"also": [":(top)x"]},
        {"adapters": ["../../x.py"]},
        {"extra": 1},
    ],
)
def test_a_lock_file_that_is_refused(tmp_path: Path, wrong: dict[str, Any]) -> None:
    data = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    data["sources"]["trl"] |= wrong
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match=re.escape(str(path))):
        load_lock(path)


@pytest.mark.parametrize("change", ["same id", "no source"])
def test_a_lock_file_that_contradicts_itself(tmp_path: Path, change: str) -> None:
    data = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    first = data["groups"][0]["targets"][0]
    if change == "same id":
        data["groups"][1]["targets"][0]["id"] = first["id"]
    else:
        first["source"] = "nowhere"
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError, match="nowhere" if change == "no source" else first["id"]):
        load_lock(path)


def test_the_fetch_command(
    tmp_path: Path, lock_of: Callable[..., Lock], monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "audits" / "targets.lock.json"
    file.write_text(lock_of().model_dump_json())
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.app, ["fetch", "audits/targets.lock.json"])
    assert result.exit_code == 0, result.output
    assert "grove" in result.stdout
    assert (tmp_path / ".graderaudit/targets/grove/src/maple.py").is_file()
    assert (tmp_path / ".graderaudit/.gitignore").read_text() == "*\n"
    assert (tmp_path / ".graderaudit").stat().st_mode & 0o777 == 0o700
    missing = CliRunner().invoke(cli.app, ["fetch", "nowhere.json"])
    assert missing.exit_code == 2 and "nowhere.json" in missing.stderr


# What the results depend on


def test_the_inputs_of_a_group(tmp_path: Path) -> None:
    """The number changes with everything that can change a result, and with nothing else."""

    def number(change: Callable[[Path], None] = lambda audits: None) -> str:
        audits = tmp_path / "audits"
        shutil.rmtree(audits, ignore_errors=True)
        shutil.copytree(AUDITS, audits)
        change(audits)
        lock_file = audits / "targets.lock.json"
        audit = GroupAudit(lock_file, load_lock(lock_file), "reward-functions", tmp_path)
        return audit.inputs()

    def replace(name: str, old: str, new: str) -> Callable[[Path], None]:
        def change(audits: Path) -> None:
            file = audits / name
            text = file.read_text(encoding="utf-8")
            assert old in text
            file.write_text(text.replace(old, new, 1), encoding="utf-8")

        return change

    def append(name: str, text: str) -> Callable[[Path], None]:
        def change(audits: Path) -> None:
            with (audits / name).open("a", encoding="utf-8") as file:
                file.write(text)

        return change

    group = LOCK.group("reward-functions")
    sample = f"samples/{group.targets[0].id}.jsonl"
    first = number()
    assert first == number()
    assert first == number(append(group.config, "\n# a comment\n"))
    assert first == number(append("README.md", "\nmore\n"))
    changes = [
        replace("targets.lock.json", LOCK.sources["trl"].commit, "0" * 40),
        replace(sample, "1,000", "1000"),
        append("adapters/verl_math_dapo.py", "\n"),
        append("requirements/trl.txt", "\n"),
        replace(group.config, "timeout_s = ", "timeout_s = 1"),
    ]
    assert len({first, *map(number, changes)}) == 1 + len(changes)


RESULTS = ROOT / "results" / "audits"


@pytest.mark.parametrize("file", sorted(RESULTS.glob("*.json")), ids=lambda file: file.stem)
def test_published_results_belong_to_these_inputs(tmp_path: Path, file: Path) -> None:
    """Results for these inputs have the lock file's targets.

    A file may be older than a sample, a setting or a pin. A group that is withheld can't be written
    again. A test that failed or was skipped for it would point at it, because anyone can read the
    log. So this one passes, and ``publish`` tells the owner.
    """
    public = json.loads(file.read_text(encoding="utf-8"))
    audit = GroupAudit(LOCK_FILE, LOCK, file.stem, tmp_path)
    if public["inputs"] != audit.inputs():
        return
    assert public["targets"] == len(audit.group.targets)
    if public["results"] is not None:
        assert [row["id"] for row in public["results"]] == [t.id for t in audit.group.targets]


def test_the_summary_is_current(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It is made from the lock file and the published groups. Publishing nothing new keeps it."""
    shutil.copytree(AUDITS, tmp_path / "audits")
    shutil.copytree(RESULTS.parent, tmp_path / "results")
    monkeypatch.chdir(tmp_path)
    assert CliRunner().invoke(cli.app, ["publish", "--start-ledger"]).exit_code == 2
    for file in RESULTS.parent.rglob("*.json"):
        copy = tmp_path / "results" / file.relative_to(RESULTS.parent)
        assert copy.read_bytes() == file.read_bytes()


@pytest.mark.parametrize("name", ["adapter.py", "Adapter.py", "ADAPTER.PY"])
def test_an_adapter_is_not_written_through_a_fetched_link(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock], name: str
) -> None:
    """A machine that ignores case takes all three names for the adapter's."""
    outside = tmp_path / "outside.txt"
    outside.write_text("mine\n")
    (upstream / name).symlink_to(outside)
    head = commit(upstream, "a link at the top")
    lock = lock_of(head, also=["LICENSE", name])
    # A fetched file under the adapter's own name is then refused, which is fine.
    with suppress(FetchError):
        fetch(lock, tmp_path / "audits", tmp_path / "store")
    assert outside.read_text() == "mine\n"


def with_attributes(upstream: Path) -> str:
    (upstream / "src" / ".gitattributes").write_text("*.py text eol=crlf ident\n")
    (upstream / "src" / "maple.py").write_text("maple\n# $Id$\n")
    return commit(upstream, "attributes")


def test_attributes_do_not_change_what_is_fetched(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock]
) -> None:
    fetch(lock_of(with_attributes(upstream)), tmp_path / "audits", tmp_path / "store")
    assert (tmp_path / "store" / "grove" / "src" / "maple.py").read_bytes() == b"maple\n# $Id$\n"


def test_bytes_that_are_not_the_pinned_ones_are_refused(
    tmp_path: Path,
    upstream: Path,
    lock_of: Callable[..., Lock],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each file is compared with its id in the commit, whatever may have changed it."""
    monkeypatch.setattr(targets, "RAW_BYTES", "")
    with pytest.raises(FetchError, match=r"maple\.py"):
        fetch(lock_of(with_attributes(upstream)), tmp_path / "audits", tmp_path / "store")
    assert not (tmp_path / "store" / "grove").exists()


def test_a_project_that_moved_is_fetched_from_its_new_address(
    tmp_path: Path, upstream: Path, lock_of: Callable[..., Lock]
) -> None:
    head = git(upstream, "rev-parse", "HEAD")
    new = upstream.parent / "moved"
    upstream.rename(new)
    lock = lock_of(head, moved_to=f"{targets.HOST}grove/moved")
    assert fetch(lock, tmp_path / "audits", tmp_path / "store") == {"grove": 3}
    assert lock.sources["grove"].address.endswith("grove/moved")


def test_a_new_address_does_not_change_what_an_audit_was_made_from(tmp_path: Path) -> None:
    """The commit pins the content, so reports that were made before the move stay valid."""
    before = GroupAudit(LOCK_FILE, LOCK, "reward-functions", tmp_path).inputs()
    content = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    content["sources"]["verl"].pop("moved_to")
    shutil.copytree(AUDITS, tmp_path / "audits")
    old = tmp_path / "audits" / "targets.lock.json"
    old.write_text(json.dumps(content), encoding="utf-8")
    assert GroupAudit(old, load_lock(old), "reward-functions", tmp_path).inputs() == before
    assert LOCK.sources["verl"].address == "https://github.com/verl-project/verl"
