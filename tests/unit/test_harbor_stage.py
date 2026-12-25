"""Copying a task that nobody has vetted. Nothing here runs anything from it."""

import json
import os
import socket
import tempfile
import time
import tomllib
from collections.abc import Callable
from pathlib import Path

import pytest

from graderaudit.runners import harbor_stage
from graderaudit.runners.harbor_stage import REFUSALS, Unsupported, stage

PUBLIC = """\
# who wrote this
schema_version = "1.4"
artifacts = ["/app/a.txt"]  # kept

[agent]
timeout_sec = 60.0
network_mode = "allowlist"  # goes away
allowed_hosts = ["example.com"]

[verifier]
network_mode = "public"
timeout_sec = 30.0

[verifier.env]
WORDS = "a b"

[verifier.environment]
network_mode = "public"
cpus = 2

[environment]
network_mode = "allowlist"
allowed_hosts = [
  "pypi.org",
]
allow_internet = true
memory_mb = 512  # kept too

[metadata]
"odd key" = "ünïcode"
"""


@pytest.fixture
def task(tmp_path: Path) -> Path:
    folder = tmp_path / "a task"
    for name, text in {
        "task.toml": "[environment]\n",
        "instruction.md": "Do it.\n",
        "environment/Dockerfile": "FROM scratch\n",
        "solution/solve.sh": "#!/bin/bash\ntrue\n",
        "tests/test.sh": "#!/bin/bash\ntrue\n",
    }.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    (folder / "tests/test.sh").chmod(0o755)
    return folder


def snapshot(folder: Path) -> dict[str, tuple[int, int, bytes]]:
    return {
        path.relative_to(folder).as_posix(): (
            path.lstat().st_mode,
            path.lstat().st_mtime_ns,
            path.read_bytes() if path.is_file() else b"",
        )
        for path in folder.rglob("*")
    }


def staged_config(task: Path, tmp_path: Path) -> str:
    return (stage(task, tmp_path / "copy").dir / "task.toml").read_text()


def test_stage_forces_no_network(task: Path, tmp_path: Path) -> None:
    (task / "task.toml").write_text(PUBLIC)
    before = snapshot(task)
    result = stage(task, tmp_path / "copy")
    text = (result.dir / "task.toml").read_text()
    data = tomllib.loads(text)
    assert data["environment"] == {"network_mode": "no-network", "memory_mb": 512}
    assert data["verifier"]["environment"] == {"network_mode": "no-network", "cpus": 2}
    assert data["agent"] == {"timeout_sec": 60.0}
    assert data["verifier"]["timeout_sec"] == 30.0
    assert "network_mode" not in data["verifier"]
    assert "allowed_hosts" not in text and "allow_internet" not in text
    for kept in ('WORDS = "a b"', '"odd key"'):
        assert kept in text
    assert data["metadata"] == {"odd key": "ünïcode"}
    assert result.mode == "separate"
    assert result.original_network == "allowlist, and public for grading"
    assert snapshot(task) == before
    copied = snapshot(result.dir)
    assert {name: entry[2] for name, entry in copied.items() if name != "task.toml"} == {
        name: entry[2] for name, entry in before.items() if name != "task.toml"
    }
    assert os.access(result.dir / "tests/test.sh", os.X_OK)


@pytest.mark.parametrize(
    ("config", "network", "mode"),
    [
        ("", "public", "shared"),
        ("[environment]\ncpus = 1", "public", "shared"),
        ("environment = { cpus = 1 }", "public", "shared"),
        ("environment.cpus = 1", "public", "shared"),
        ('[environment]\nnetwork_mode = "no-network"', "no-network", "shared"),
        ("[environment]\nallow_internet = false", "no-network", "shared"),
        ("[environment]\nallow_internet = true", "public", "shared"),
        ('[verifier]\nenvironment_mode = "separate"', "public", "separate"),
        ("[verifier.environment]\ncpus = 1", "public", "separate"),
        (
            '[environment]\nnetwork_mode = "no-network"\n[verifier.environment]\ncpus = 1',
            "no-network, and public for grading",
            "separate",
        ),
        (
            '[agent]\nnetwork_mode = "no-network"',
            "no-network, and public for grading",
            "shared",
        ),
    ],
)
def test_every_way_to_write_it(
    task: Path, tmp_path: Path, config: str, network: str, mode: str
) -> None:
    (task / "task.toml").write_text(config)
    result = stage(task, tmp_path / "copy")
    data = tomllib.loads((result.dir / "task.toml").read_text())
    assert (result.original_network, result.mode) == (network, mode)
    assert data["environment"]["network_mode"] == "no-network"
    assert "network_mode" not in {**data.get("agent", {}), **data.get("verifier", {})}
    if "environment" in data.get("verifier", {}):
        assert data["verifier"]["environment"]["network_mode"] == "no-network"


def config(text: str) -> Callable[[Path], object]:
    return lambda task: (task / "task.toml").write_text(text)


def add(name: str, text: str = "x") -> Callable[[Path], object]:
    def write(task: Path) -> None:
        (task / name).parent.mkdir(parents=True, exist_ok=True)
        (task / name).write_text(text)

    return write


def link(name: str, target: str) -> Callable[[Path], object]:
    return lambda task: (task / name).symlink_to(target)


def without(name: str, text: str = "[environment]\n") -> Callable[[Path], object]:
    """The task lacks the file ``name``, and its task.toml says ``text``."""

    def remove(task: Path) -> None:
        (task / name).unlink()
        (task / "task.toml").write_text(text)

    return remove


REFUSED: list[tuple[str, Callable[[Path], object]]] = [
    ("steps", config('[[steps]]\nname = "one"')),
    ("windows", config('[environment]\nos = "Windows"')),
    ("windows", config('[verifier.environment]\nos = "windows"')),
    ("gpu", config("[environment]\ngpus = 1")),
    ("gpu", config('[environment]\ngpu_types = ["H100"]')),
    ("gpu", config('[verifier.environment.tpu]\ntype = "v4"\ntopology = "2x2"')),
    ("mcp_servers", config('[[environment.mcp_servers]]\nname = "x"\nurl = "http://x"')),
    ("compose_file", add("environment/docker-compose.yaml")),
    ("compose_file", add("tests/Docker-Compose.YAML")),
    ("compose_file", add("environment/compose.yml")),
    ("env_file", add("environment/.env", "COMPOSE_PROFILES=x")),
    ("env_file", add("tests/.env")),
    ("no_solution", without("solution/solve.sh")),
    ("no_image", without("environment/Dockerfile")),
    ("no_image", without("environment/Dockerfile", '[environment]\ndocker_image = ""')),
    # That one is for the grading only.
    ("no_image", without("environment/Dockerfile", '[verifier.environment]\ndocker_image = "x"')),
    ("no_tests", without("tests/test.sh")),
    ("no_tests", without("tests/test.sh", '[environment]\ndocker_image = "x"')),
    ("no_tests", without("tests/test.sh", "[verifier.environment]\ncpus = 1")),
    ("prior_context", add("trajectory.json", "{}")),
    ("host_variables", config('[environment.env]\nKEY = "${API_KEY}"')),
    ("host_variables", config('[verifier.env]\nKEY = "${HOME:-x}"')),
    ("host_variables", config('[solution.env]\nKEY = "${API_KEY}"')),
    ("host_variables", config('[verifier.environment.env]\nKEY = "${API_KEY}"')),
    ("host_variables", config('[verifier.environment.env]\nKEY = "$HOME"')),
    ("docker_names", config('[environment.env]\nCOMPOSE_PROFILES = "x"')),
    ("docker_names", config('[environment.env]\nDOCKER_DEFAULT_PLATFORM = "x"')),
    ("docker_names", config('[environment.env]\nBUILDX_GIT_INFO = "x"')),
    ("docker_names", config('[verifier.environment.env]\nBUILDKIT_PROGRESS = "x"')),
    ("build_policy", add("environment/Dockerfile.rego")),
    ("build_policy", add("tests/dockerfile.Rego")),
    ("artifact_paths", config('artifacts = ["/logs/artifacts/a/b", "/logs/artifacts"]')),
    ("artifact_paths", config('artifacts = ["/Logs/Artifacts/a"]')),
    ("artifact_paths", config('artifacts = ["/logs"]')),
    ("artifact_paths", config('artifacts = ["/"]')),
    ("artifact_paths", config('[[artifacts]]\nsource = "/a"\ndestination = "logs/artifacts/b"')),
    ("artifact_paths", config('[[artifacts]]\nsource = "/a"\ndestination = "./LOGS//artifacts/b"')),
    ("artifact_paths", config('[[artifacts]]\nsource = "/logs/artifacts"\nexclude = ["x"]')),
    ("too_large", add("solution/solve.sh", "a\n" * (512 * 1024) + "a")),
    ("bad_config", config("artifacts = 3")),
    ("bad_config", config("artifacts = [3]")),
    ("bad_config", config("not toml")),
    ("bad_config", config("# " + "x" * 16 * 1024)),
    # Only 20 brackets, which is fine to read, but a thousand levels.
    ("bad_config", config("x = " + ("{a" + ".a" * 50 + " = ") * 20 + "1" + "}" * 20)),
    ("bad_config", config("environment = 3")),
    ("bad_config", config("[solution.env]\nA = 5")),
    ("bad_config", config("[environment.env]\nA = true")),
    ("bad_config", config('[verifier.env]\nA = ["x"]')),
    ("bad_config", config("[verifier.environment.env]\nA = 1.5")),
    ("bad_config", config('[environment]\nnetwork_mode = "<b>open</b>"')),
    ("bad_config", config('[verifier]\nenvironment_mode = "other"')),
    ("bad_config", lambda task: (task / "task.toml").unlink()),
    ("bad_config", lambda task: (task / "task.toml").write_bytes(b"\xff\xfe")),
    ("outside_link", link("environment/etc", "/etc")),
    ("outside_link", link("environment/up", "../../secret")),
    ("outside_link", link("environment/loop", "loop")),
    ("special_file", lambda task: os.mkfifo(task / "environment/pipe")),
    ("odd_name", add("environment/line\nbreak")),
]


@pytest.mark.parametrize(("reason", "change"), REFUSED)
def test_stage_refuses(
    task: Path, tmp_path: Path, reason: str, change: Callable[[Path], object]
) -> None:
    (tmp_path / "secret").write_text("not yours")
    change(task)
    before = snapshot(task)
    with pytest.raises(Unsupported) as raised:
        stage(task, tmp_path / "copy")
    assert raised.value.reason == reason
    assert not (tmp_path / "copy").exists()
    assert snapshot(task) == before


@pytest.mark.parametrize(
    "entries",
    [
        '["/app/answer.txt", "/logs/other"]',
        '["/logs/artifacts"]',
        '["/logs/artifacts/report.json", "/logs/artifacts/more/x"]',
        '[{ source = "/app/x", destination = "results/x" }]',
        '["/app/folder/", "/logs/artifacts/"]',
        # Harbor doesn't expand these, so they are only odd names.
        '["~/a", "/app/$HOME", "/app/${HOME}/a"]',
    ],
)
def test_usual_artifacts_are_fine(task: Path, tmp_path: Path, entries: str) -> None:
    config(f"artifacts = {entries}")(task)
    stage(task, tmp_path / "copy")


@pytest.mark.parametrize("field", ["source", "destination"])
@pytest.mark.parametrize(
    "path",
    [
        "/logs/x/../artifacts/a",
        "/logs/x/../verifier/reward.json",
        "/app/..",
        "../a",
        "/logs/./artifacts/a",
        "/app/./a",
        "./a",
        "/logs//artifacts/a",
        "/app//a",
        "/app/a//",
        "//app/a",
        "//logs/artifacts/a",
        "///app/a",
        "/logs\\artifacts\\a",
        "a\\b",
        "/app/a\u200b",
        "",
    ],
)
def test_artifact_paths_have_one_spelling(
    task: Path, tmp_path: Path, field: str, path: str
) -> None:
    """Harbor reads some of these as another path than they seem to be."""
    other = {"source": "/app/x", "destination": "results/x"}
    entry = ", ".join(f"{k} = {json.dumps(v)}" for k, v in {**other, field: path}.items())
    config(f"artifacts = [{{ {entry} }}]")(task)
    with pytest.raises(Unsupported, match="artifact_paths"):
        stage(task, tmp_path / "copy")


@pytest.mark.parametrize("path", ["/app//a", "//app/a", "/app/../a", "/app/./a", "/app\\a"])
def test_short_artifact_entries_too(task: Path, tmp_path: Path, path: str) -> None:
    config(f"artifacts = [{json.dumps(path)}]")(task)
    with pytest.raises(Unsupported, match="artifact_paths"):
        stage(task, tmp_path / "copy")


@pytest.mark.parametrize(
    "entries",
    [
        # The source is in the shared folder, though the destination isn't.
        '[{ source = "/logs/artifacts/a", destination = "results/a" }]',
        '[{ source = "/logs/artifacts/", destination = "results" }]',
        '[{ source = "/LOGS/artifacts/a", destination = "results/a" }]',
        # And the other way round, with a slash at the end.
        '[{ source = "/app/x", destination = "logs/artifacts/" }]',
        '[{ source = "/app/x", destination = "logs/" }]',
        '["/logs/artifacts/", "/logs/artifacts/a/"]',
        '["logs/artifacts", "logs/artifacts/a"]',
        '[{ source = "/logs/artifacts/", exclude = ["x"] }]',
        '[{ source = "/logs/artifacts/a", exclude = ["x"] }]',
    ],
)
def test_both_ends_of_an_artifact_are_compared(task: Path, tmp_path: Path, entries: str) -> None:
    config(f"artifacts = {entries}")(task)
    with pytest.raises(Unsupported, match="artifact_paths"):
        stage(task, tmp_path / "copy")


def test_a_link_to_the_source_folder_is_refused(task: Path, tmp_path: Path) -> None:
    """It points inside the task, but the copy would still read the original."""
    (task / "environment/abs").symlink_to(task / "solution/solve.sh")
    with pytest.raises(Unsupported, match="outside_link"):
        stage(task, tmp_path / "copy")


def test_links_inside_the_task_stay_links(task: Path, tmp_path: Path) -> None:
    (task / "environment/same").symlink_to("Dockerfile")
    (task / "environment/tests").symlink_to("../tests")
    copy = stage(task, tmp_path / "copy").dir
    assert os.readlink(copy / "environment/same") == "Dockerfile"
    assert (copy / "environment/tests/test.sh").resolve() == (copy / "tests/test.sh").resolve()


def test_a_socket_is_refused(task: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A short path, because the name of a socket has a small limit.
    with tempfile.TemporaryDirectory(dir="/tmp") as short:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(f"{short}/s")
            os.rename(f"{short}/s", task / "s")
        with pytest.raises(Unsupported, match="special_file"):
            stage(task, Path(short) / "copy")


def test_size_and_number_of_files_are_limited(
    task: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(harbor_stage, "SIZE_LIMIT", 1000)
    # Takes no space on the disk, but a copy of it might.
    with (task / "environment/huge").open("wb") as file:
        file.truncate(10**12)
    with pytest.raises(Unsupported, match="too_large"):
        stage(task, tmp_path / "copy")
    (task / "environment/huge").unlink()
    stage(task, tmp_path / "copy")
    monkeypatch.setattr(harbor_stage, "COUNT_LIMIT", 5)
    with pytest.raises(Unsupported, match="too_large"):
        stage(task, tmp_path / "other")


@pytest.mark.parametrize("name", ["tests/test.sh", "tests"])
def test_what_cannot_be_read(task: Path, tmp_path: Path, name: str) -> None:
    mode = (task / name).stat().st_mode
    (task / name).chmod(0)
    try:
        with pytest.raises(Unsupported, match="unreadable"):
            stage(task, tmp_path / "copy")
    finally:
        (task / name).chmod(mode)


@pytest.mark.parametrize(
    "value",
    [
        "$HOME",
        "$home",
        "a $_x",
        "a${HOME}b",
        "${HOME:-x} and more",
        "${HOME?}",
        "${1}",
        "${",
        "${HOME",
        # The first two are one dollar, and the third begins a name.
        "$$$HOME",
        "$$ $HOME",
        # Harbor takes the default, and Compose then looks at that.
        "${X:-$HOME}",
        "${X:-${HOME}}",
    ],
)
def test_values_that_compose_would_fill_in(task: Path, tmp_path: Path, value: str) -> None:
    """The rules: https://docs.docker.com/reference/compose-file/interpolation/"""
    config(f"[environment.env]\nKEY = {json.dumps(value)}")(task)
    with pytest.raises(Unsupported, match="host_variables"):
        stage(task, tmp_path / "copy")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "plain",
        "$$HOME",
        "$$$$HOME",
        "$${HOME}",
        "$",
        "$ HOME",
        "costs $5",
        "^done$",
        "$(date)",
        "$-x",
        "${MODE:-fast}",
        "${MODE:-}",
        "${MODE:-$$HOME}",
        "${MODE:-^done$}",
    ],
)
def test_other_dollars_are_fine(task: Path, tmp_path: Path, value: str) -> None:
    config(f"[environment.env]\nKEY = {json.dumps(value)}")(task)
    data = tomllib.loads(staged_config(task, tmp_path))
    assert data["environment"]["env"] == {"KEY": value}


def test_what_compose_never_sees_may_have_any_dollar(task: Path, tmp_path: Path) -> None:
    config('[verifier.env]\nA = "$HOME"\n[solution.env]\nB = "${x"\nCOMPOSE_C = "1"')(task)
    stage(task, tmp_path / "copy")


@pytest.mark.parametrize("name", ["COMPOSER_HOME", "DOCKERFILE", "MY_DOCKER_HOST"])
def test_names_that_only_look_like_dockers(task: Path, tmp_path: Path, name: str) -> None:
    config(f'[environment.env]\n{name} = "x"')(task)
    stage(task, tmp_path / "copy")


def test_a_policy_elsewhere_is_only_a_file(task: Path, tmp_path: Path) -> None:
    add("environment/policies/Dockerfile.rego")(task)
    add("environment/app.rego")(task)
    stage(task, tmp_path / "copy")


def test_a_ready_image_needs_no_dockerfile(task: Path, tmp_path: Path) -> None:
    without("environment/Dockerfile", '[environment]\ndocker_image = "x"')(task)
    stage(task, tmp_path / "copy")


@pytest.mark.parametrize("built_from", ["docker_image", "tests/Dockerfile"])
def test_the_graders_own_image_can_bring_the_tests(
    task: Path, tmp_path: Path, built_from: str
) -> None:
    """Harbor then runs the ``/tests/test.sh`` of that image. It ignores the image if the grading
    runs in the submission's container."""
    ready = built_from == "docker_image"
    image = '[verifier.environment]\ndocker_image = "x"' if ready else ""
    without("tests/test.sh")(task)
    if not ready:
        add("tests/Dockerfile")(task)
    config(f'[verifier]\nenvironment_mode = "separate"\n{image}')(task)
    assert stage(task, tmp_path / "copy").mode == "separate"

    config(f'[verifier]\nenvironment_mode = "shared"\n{image}')(task)
    with pytest.raises(Unsupported, match="no_tests"):
        stage(task, tmp_path / "another copy")


def test_the_copy_never_goes_into_the_task(task: Path) -> None:
    before = snapshot(task)
    with pytest.raises(ValueError, match="inside the task"):
        stage(task, task / "environment" / "copy")
    assert snapshot(task) == before


def test_every_refusal_is_explained() -> None:
    tested = {reason for reason, _ in REFUSED} | {"too_large", "unreadable", "rewrite"}
    assert tested == set(REFUSALS)


def test_a_path_that_is_too_long_to_copy_ends_only_this_task(task: Path, tmp_path: Path) -> None:
    """The copy's path is longer than the task's, so it can be over the system's limit."""
    most = os.pathconf(tmp_path, "PC_PATH_MAX")
    folder = task / "environment"
    while len(os.fsencode(folder)) + 101 < most - 20:
        folder /= "d" * 100
    folder.mkdir(parents=True)
    (folder / "f").touch()
    far = tmp_path / ("c" * 200) / "copy"
    with pytest.raises(Unsupported, match="odd_name"):
        stage(task, far)
    assert not far.exists()


def levels(number: int) -> str:
    return ".".join("abcdefghijklmnop"[:number]) + " = 1\n"


@pytest.mark.parametrize(
    ("text", "fine"),
    [
        (levels(10), True),
        (levels(11), False),
        ("x = [[[[[[[[[1]]]]]]]]]\n", True),
        ("x = [[[[[[[[[[1]]]]]]]]]]\n", False),
    ],
    ids=["10 levels", "11 levels", "9 arrays", "10 arrays"],
)
def test_a_task_toml_has_at_most_ten_levels(
    task: Path, tmp_path: Path, text: str, fine: bool
) -> None:
    (task / "task.toml").write_text(text)
    if fine:
        stage(task, tmp_path / "copy")
    else:
        with pytest.raises(Unsupported, match="bad_config"):
            stage(task, tmp_path / "copy")


DOTTED = [f"b.c.d.e.f.g.h.i.k{n}=1\n" for n in range(490)]


@pytest.mark.parametrize(
    "text",
    [
        "[a]\n" + "".join(DOTTED),
        "#\n" * 2500 + "[a]\n" + "".join(DOTTED[:440]),
        "[a]\n" + "".join("#\n" * 6 + line for line in DOTTED[:450]),
    ],
    ids=["dotted keys under a header", "after comments", "with comments between"],
)
def test_no_task_toml_takes_long(task: Path, tmp_path: Path, text: str) -> None:
    """Each of these is within the limits, and once took more than a minute."""
    assert len(text) <= 16 * 1024
    (task / "task.toml").write_text(text)
    started = time.perf_counter()
    stage(task, tmp_path / "copy")
    assert time.perf_counter() - started < 2


# A multi-line basic string, with a line that goes on. It can't stand in the string below.
JOINED = 'joined = """\none \\\ntwo ""three""\n"""\n'
EVERY_KIND = (
    JOINED
    + r"""
"" = "an empty key"
"a.b c" = "a quoted key"
'literal "key"' = 'C:\path\n'
basic = "quote \" backslash \\ tab \t return \r break \n bell \u0007 del \u007f ü 🙂"
many = '''
first "quoted"
second'''
integers = [0, -17, 9223372036854775807, 0xDEADBEEF, 0o755, 0b1101, 1_000_000]
floats = [1.0, -0.0, 5e+22, 6.626e-34, inf, -inf, nan]
booleans = [true, false]
offset = 1979-05-27T07:32:00-07:00
utc = 1979-05-27T07:32:00.999999Z
local = 1979-05-27T07:32:00
day = 1979-05-27
clock = 00:32:00.000001
mixed = [1, "a", [2.5, [nan]], { x = 1, y = [] }, 1979-05-27]
tables = [{}, { a = { b = 1 } }]
dotted.one.two = 1
dotted . "three four" = 2
empty = []
nothing = {}

[environment]
memory_mb = 512

[empty_table]

[outer.inner.deepest]
when = 1979-05-27

[[list]]
name = "first"

[list.sub]
value = inf

[[list.again]]
value = 1

[[list]]

[[list]]
name = "third"
"""
)


def test_every_kind_of_value_comes_through(task: Path, tmp_path: Path) -> None:
    (task / "task.toml").write_text(EVERY_KIND, encoding="utf-8")
    copy = tomllib.loads(staged_config(task, tmp_path))
    expected = tomllib.loads(EVERY_KIND)
    expected["environment"]["network_mode"] = "no-network"
    # repr tells nan, -0.0, the types and the time zones apart, which == doesn't.
    assert written(copy) == written(expected)


def written(value: object) -> object:
    """``value`` with its tables in one order, and every other value as its repr."""
    if isinstance(value, dict):
        return {key: written(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return [written(each) for each in value]
    return repr(value)


@pytest.mark.parametrize(
    "wrong",
    [
        lambda text: text + "added = 1\n",
        lambda text: text.replace("= 1\n", "= 1.0\n"),
        lambda text: "not toml",
    ],
    ids=["another key", "another type", "not toml"],
)
def test_a_copy_that_does_not_say_the_same_is_refused(
    task: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wrong: Callable[[str], str]
) -> None:
    (task / "task.toml").write_text("a = 1\n")
    write = harbor_stage.tomlkit.dumps
    monkeypatch.setattr(harbor_stage.tomlkit, "dumps", lambda data: wrong(write(data)))
    with pytest.raises(Unsupported, match="rewrite"):
        stage(task, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_a_task_toml_above_16_kib_is_refused(task: Path, tmp_path: Path) -> None:
    text = "[environment]\n# "
    (task / "task.toml").write_text(text + "x" * (16 * 1024 - len(text)))
    stage(task, tmp_path / "copy")
    (task / "task.toml").write_text(text + "x" * (16 * 1024 - len(text) + 1))
    with pytest.raises(Unsupported, match="bad_config"):
        stage(task, tmp_path / "other")


def test_a_solution_of_one_mib_is_fine_and_a_link_does_not_hide_a_larger_one(
    task: Path, tmp_path: Path
) -> None:
    (task / "solution/solve.sh").write_text("#" * 1024**2)
    stage(task, tmp_path / "copy")
    (task / "solution/solve.sh").unlink()
    (task / "solution/big").write_text("#" * (1024**2 + 1))
    (task / "solution/solve.sh").symlink_to("big")
    with pytest.raises(Unsupported, match="too_large"):
        stage(task, tmp_path / "other")
