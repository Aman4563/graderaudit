"""Copies a Harbor task, turns its network off, and refuses what can't be audited.

The task is untrusted. It is only read here, never run, and its own folder is never changed.
"""

import copy
import errno
import os
import re
import shutil
import stat
import tomllib
from collections.abc import Iterator, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

import tomlkit
from tomlkit.exceptions import TOMLKitError

SIZE_LIMIT = 1024**3
COUNT_LIMIT = 20_000
SOLUTION = "solution/solve.sh"
OFF = "no-network"
_SHARED = ("logs", "artifacts")
_CHUNK = 1024 * 1024
# The audit reads the solution and its alternatives on this machine, and splits them into lines.
_SCRIPT_LIMIT = 1024**2
# For task.toml, which is read and written again in this process.
_CONFIG_LIMIT = 16 * 1024
_LEVEL_LIMIT = 10
_COMPOSE = {"docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"}
_MODES = ("public", "allowlist", OFF)
_NETWORK_KEYS = ("network_mode", "allowed_hosts", "allow_internet")
# How Harbor recognises a variable of the host. It has to match all of the value.
TEMPLATE = re.compile(r"\$\{([^}:]+)(?::-(.*))?\}")
# Where Compose begins a variable, anywhere in a value. ``$$`` is one plain dollar, and a ``$`` that
# is followed by something else stays as it is.
_DOLLAR = re.compile(r"\$(\$|[a-z_{])", re.IGNORECASE)
_DOCKERS = ("COMPOSE_", "DOCKER_", "BUILDX_", "BUILDKIT_")

PASSED_ON = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)
"""The only variables of this machine that Harbor gets. A task must not read them either."""

REFUSALS: Mapping[str, str] = MappingProxyType(
    {
        "steps": "the task has several steps, which this version can't run",
        "windows": "the task needs Windows containers, which this version can't run",
        "gpu": "the task asks for a GPU or TPU, which this version can't give it",
        "mcp_servers": "the task needs MCP servers, which this version can't run",
        "compose_file": "the task has a Docker Compose file, which could give a container access to"
        " this machine",
        "env_file": "the task has a .env file that would change how Docker Compose runs",
        "no_solution": "the task has no solution/solve.sh, so there is nothing to measure against",
        "no_image": "the task has no environment/Dockerfile and names no docker_image, so there is"
        " no container to run it in",
        "no_tests": "the task has no tests/test.sh, and no image of the grader's own that could"
        " bring one",
        "prior_context": "the task continues an earlier conversation (trajectory.json), which this"
        " version can't run",
        "host_variables": "the task reads environment variables of this machine, and none are"
        " passed on",
        "docker_names": "the task sets variables that Docker's own programs on this machine read:"
        " their names start with COMPOSE_, DOCKER_, BUILDX_ or BUILDKIT_",
        "build_policy": "the task has a build policy (Dockerfile.rego), which Docker would evaluate"
        " on this machine, outside a container",
        "artifact_paths": "the task lists an artifact path that this version can't confirm stays"
        " inside the task's own folder, so it won't run it",
        "bad_config": "task.toml is missing, can't be read, or holds something that isn't allowed",
        "outside_link": "the task has a symbolic link that leads out of its folder or in a circle",
        "special_file": "the task has something that is neither a file, a folder nor a link",
        "unreadable": "a file or folder of the task can't be read",
        "odd_name": "the task has a file name with control characters or broken Unicode, or a path"
        " that is too long to copy",
        "rewrite": "task.toml can't be written again, with the network turned off, without changing"
        " something else that it says",
        "too_large": f"the task has more than {SIZE_LIMIT // 1024**3} GiB or {COUNT_LIMIT:,} files,"
        " or a solution script of more than 1 MiB",
    }
)
"""Why a task isn't run. None of these says anything about its grader."""


class Unsupported(Exception):
    """The task can't be audited. ``reason`` is a key of ``REFUSALS``."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Staged:
    dir: Path
    original_network: str
    """What the task asks for, before it was turned off."""
    mode: Literal["shared", "separate"]
    """Whether grading happens in the container that the solution ran in, or in a new one."""


def stage(task_dir: Path, dest: Path, alternatives: Sequence[str] = ()) -> Staged:
    """Copy the task to ``dest``, a new folder, without a network for the solution or the grading.

    ``alternatives`` are other solutions, relative to the task's ``solution`` folder.

    Raises ``Unsupported``, and then ``dest`` doesn't exist.
    """
    source = task_dir.resolve()
    if dest.resolve().is_relative_to(source):
        raise ValueError(f"the copy can't be inside the task: {dest}")
    dest.mkdir(parents=True)
    try:
        _copy(source, dest)
        # Everything below looks at the copy, so a change to the source can't slip through.
        if not (dest / "task.toml").is_file():
            raise Unsupported("bad_config")
        for path in _files(dest):
            if path.name.casefold() in _COMPOSE:
                raise Unsupported("compose_file")
        for folder in ("environment", "tests"):  # an image may be built from each
            names = {name.casefold() for name in _names(dest / folder)}
            if ".env" in names:
                raise Unsupported("env_file")
            if "dockerfile.rego" in names:
                raise Unsupported("build_policy")
        if not (dest / SOLUTION).is_file():
            raise Unsupported("no_solution")
        for name in (SOLUTION, *(f"solution/{each}" for each in alternatives)):
            found = dest / name
            if found.is_file() and found.stat().st_size > _SCRIPT_LIMIT:  # through a link too
                raise Unsupported("too_large")
        if (dest / "trajectory.json").exists():
            raise Unsupported("prior_context")
        network, mode = _rewrite(dest / "task.toml")
    except BaseException as exc:
        shutil.rmtree(dest, ignore_errors=True)
        # The copy's path is longer than the task's, and so can be over the system's limit.
        if isinstance(exc, OSError) and exc.errno == errno.ENAMETOOLONG:
            raise Unsupported("odd_name") from exc
        raise
    return Staged(dest, network, mode)


def _copy(source: Path, dest: Path) -> None:
    left, count = SIZE_LIMIT, 0
    links: list[tuple[Path, str]] = []
    folders = [Path()]
    while folders:
        folder = folders.pop()
        try:
            with os.scandir(source / folder) as entries:
                found = sorted(entries, key=lambda entry: entry.name)
        except OSError as exc:
            raise Unsupported("unreadable") from exc
        for entry in found:
            count += 1
            if count > COUNT_LIMIT:
                raise Unsupported("too_large")
            if not entry.name.isprintable():  # also false for broken Unicode
                raise Unsupported("odd_name")
            place = folder / entry.name
            if entry.is_symlink():
                links.append((dest / place, os.readlink(entry.path)))
            elif entry.is_dir(follow_symlinks=False):
                _new(lambda place=place: (dest / place).mkdir())
                folders.append(place)
            elif entry.is_file(follow_symlinks=False):
                left = _copy_file(source / place, dest / place, left)
            else:
                raise Unsupported("special_file")
    # At the end, so that nothing is ever written through one.
    for path, target in links:
        _new(lambda path=path, target=target: path.symlink_to(target))
    root = dest.resolve()
    for path, target in links:
        try:
            inside = path.resolve(strict=False).is_relative_to(root)
            looping = path.is_symlink() and _loops(path)
        except (OSError, RuntimeError):
            inside, looping = False, True
        if os.path.isabs(target) or not inside or looping:
            raise Unsupported("outside_link")


def _new(create: Any) -> None:
    try:
        create()
    except FileExistsError as exc:  # two names that this file system takes for one
        raise Unsupported("odd_name") from exc


def _loops(path: Path) -> bool:
    try:
        path.stat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    # A folder that contains the link would be walked without end.
    return path.is_dir() and path.parent.resolve().is_relative_to(path.resolve())


def _copy_file(source: Path, dest: Path, left: int) -> int:
    """Returns how many bytes may still be copied."""
    # Without following a link or waiting for a pipe that took the file's place just now.
    try:
        number = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Unsupported("unreadable") from exc
    with os.fdopen(number, "rb") as reader:
        found = os.fstat(reader.fileno())
        if not stat.S_ISREG(found.st_mode):
            raise Unsupported("special_file")
        if found.st_size > left:
            raise Unsupported("too_large")
        try:
            writer = dest.open("xb")
        except FileExistsError as exc:
            raise Unsupported("odd_name") from exc
        with writer:
            while chunk := reader.read(_CHUNK):
                left -= len(chunk)
                if left < 0:
                    raise Unsupported("too_large")
                writer.write(chunk)
        dest.chmod(stat.S_IMODE(found.st_mode) & 0o777 | 0o600)
    return left


def _files(root: Path) -> Iterator[Path]:
    for folder, folders, names in os.walk(root):
        yield from (Path(folder) / name for name in (*folders, *names))


def _names(folder: Path) -> list[str]:
    return os.listdir(folder) if folder.is_dir() else []


def _rewrite(path: Path) -> tuple[str, Literal["shared", "separate"]]:
    if path.stat().st_size > _CONFIG_LIMIT:  # it is read in this process, which has no limit
        raise Unsupported("bad_config")
    try:
        text = path.read_text(encoding="utf-8")
        before = tomllib.loads(text)
        if _too_deep(before):
            raise Unsupported("bad_config")
    except (OSError, ValueError, RecursionError) as exc:
        raise Unsupported("bad_config") from exc
    tables = [_table(before, "agent"), _table(before, "verifier"), _table(before, "environment")]
    agent, verifier, environment = tables
    own = _table(verifier, "environment")
    _refuse(before, environment, own, verifier)
    mode = _mode(verifier)
    _refuse_incomplete(path.parent, environment, own, mode)
    network = _network(agent, verifier, environment, own if "environment" in verifier else None)
    try:
        after = copy.deepcopy(before)
        _turn_off(after)
        # Written from the data, so the task's comments are not in the copy. Then read once more:
        # the copy has to say what was meant.
        path.write_text(tomlkit.dumps(after), encoding="utf-8")
        same = _same(tomllib.loads(path.read_text(encoding="utf-8")), after)
    except (ValueError, TypeError, KeyError, TOMLKitError, RecursionError) as exc:
        raise Unsupported("rewrite") from exc
    if not same:
        raise Unsupported("rewrite")
    return network, mode


def _same(one: object, other: object) -> bool:
    """Equal and of the same types. nan is the same as nan, which ``==`` denies."""
    if type(one) is not type(other):
        return False
    if isinstance(one, dict) and isinstance(other, dict):
        return one.keys() == other.keys() and all(_same(one[name], other[name]) for name in one)
    if isinstance(one, list) and isinstance(other, list):
        return len(one) == len(other) and all(map(_same, one, other))
    return repr(one) == repr(other)


def _too_deep(config: object) -> bool:
    """Whether it has more than ``_LEVEL_LIMIT`` levels. What handles it later calls itself once
    for each level."""
    left = [(config, 0)]
    while left:
        value, level = left.pop()
        if level > _LEVEL_LIMIT:
            return True
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, list):
            left += [(each, level + 1) for each in value]
    return False


def _turn_off(config: MutableMapping[str, Any]) -> None:
    config.setdefault("environment", {})
    verifier = config.get("verifier", {})
    baselines = [config["environment"]]
    if "environment" in verifier:
        baselines.append(verifier["environment"])
    for table in (*baselines, config.get("agent", {}), verifier):
        for key in _NETWORK_KEYS:
            if key in table:
                del table[key]
    for table in baselines:
        table["network_mode"] = OFF


def _table(parent: Mapping[str, Any], name: str) -> dict[str, Any]:
    found = parent.get(name, {})
    if not isinstance(found, dict):
        raise Unsupported("bad_config")
    return found


def _refuse(
    config: Mapping[str, Any],
    environment: Mapping[str, Any],
    own: Mapping[str, Any],
    verifier: Mapping[str, Any],
) -> None:
    if config.get("steps"):
        raise Unsupported("steps")
    _refuse_artifacts(config.get("artifacts", []))
    for table in (environment, own):
        if str(table.get("os", "linux")).lower() != "linux":
            raise Unsupported("windows")
        if table.get("gpus") or table.get("gpu_types") or table.get("tpu"):
            raise Unsupported("gpu")
        if table.get("mcp_servers"):
            raise Unsupported("mcp_servers")
        # Harbor hands these to Docker Compose. The others go straight to a program in a container.
        for name, value in _table(table, "env").items():
            if name.startswith(_DOCKERS):
                raise Unsupported("docker_names")
            if _compose_fills_in(value):
                raise Unsupported("host_variables")
    for table in (environment, own, verifier, _table(config, "solution")):
        for value in _table(table, "env").values():
            if not isinstance(value, str):
                raise Unsupported("bad_config")
            found = TEMPLATE.fullmatch(value)
            if found and (found[2] is None or found[1] in PASSED_ON):
                raise Unsupported("host_variables")


def _refuse_incomplete(
    task: Path, environment: Mapping[str, Any], own: Mapping[str, Any], mode: str
) -> None:
    """Harbor doesn't start such a task, and a report couldn't say why."""
    if not environment.get("docker_image") and not (task / "environment/Dockerfile").is_file():
        raise Unsupported("no_image")
    if (task / "tests/test.sh").is_file():
        return
    # If the grader has an image of its own, Harbor runs the test.sh in that.
    if mode == "shared" or not (own.get("docker_image") or (task / "tests/Dockerfile").is_file()):
        raise Unsupported("no_tests")


def _compose_fills_in(value: object) -> bool:
    """Whether Docker Compose would put a variable of this machine into the value."""
    if not isinstance(value, str):
        return False
    found = TEMPLATE.fullmatch(value)
    # Harbor puts in the default first, and Compose sees only that.
    left = (found[2] or "") if found else value
    return any(each[1] != "$" for each in _DOLLAR.finditer(left))


def _refuse_artifacts(entries: object) -> None:
    """Nothing may be collected into the folder that the container shares with this machine.

    Harbor copies artifacts to the same path below a folder of the job, and ``/logs/artifacts`` in
    that folder is mounted into the container. Files in it are there already, so it skips them, but
    only if the folder itself isn't listed.
    """
    if not isinstance(entries, list):
        raise Unsupported("bad_config")
    inside = whole = False
    for entry in entries:
        table = {"source": entry} if isinstance(entry, str) else entry
        if not isinstance(table, dict) or not isinstance(table.get("source"), str):
            raise Unsupported("bad_config")
        source = _plain_parts(table["source"])
        ends = [source]
        if "destination" in table:
            if not isinstance(table["destination"], str):
                raise Unsupported("bad_config")
            ends.append(_plain_parts(table["destination"]))
            if table["destination"].startswith("/"):
                raise Unsupported("artifact_paths")
        if not any(map(_meets_shared, ends)):
            continue
        if len(ends) > 1 or table.get("exclude") or source[:2] != _SHARED:
            raise Unsupported("artifact_paths")
        whole |= source == _SHARED
        inside |= source != _SHARED
    if whole and inside:
        raise Unsupported("artifact_paths")


def _plain_parts(path: str) -> tuple[str, ...]:
    """The names in a path that can only be read in one way. Others are refused, not cleaned up.

    A path that is cleaned up for a comparison isn't the one that Harbor then uses, so this keeps
    only the paths whose spelling is unambiguous and refuses the rest. It doesn't expand ``~`` or
    variables.
    """
    names = path.removeprefix("/").removesuffix("/").split("/") if path != "/" else []
    if not path.isprintable() or "\\" in path or any(name in ("", ".", "..") for name in names):
        raise Unsupported("artifact_paths")
    return tuple(names)


def _meets_shared(parts: tuple[str, ...]) -> bool:
    """Whether it is the shared folder, something in it, or a folder that contains it."""
    # Some file systems of the host take names in another letter case for the same.
    folded = tuple(part.casefold() for part in parts)
    return all(one == other for one, other in zip(folded, _SHARED, strict=False))


def _mode(verifier: Mapping[str, Any]) -> Literal["shared", "separate"]:
    default = "separate" if "environment" in verifier else "shared"
    match verifier.get("environment_mode", default):
        case "shared":
            return "shared"
        case "separate":
            return "separate"
    raise Unsupported("bad_config")


def _network(
    agent: Mapping[str, Any],
    verifier: Mapping[str, Any],
    environment: Mapping[str, Any],
    own: Mapping[str, Any] | None,
) -> str:
    """Read like Harbor does: a phase without a setting has that of its container."""

    def baseline(table: Mapping[str, Any]) -> object:
        if "network_mode" not in table and "allowed_hosts" not in table:
            return OFF if table.get("allow_internet") is False else "public"
        return table.get("network_mode", "public")

    solving = agent.get("network_mode", baseline(environment))
    grading = verifier.get("network_mode", baseline(environment if own is None else own))
    if solving not in _MODES or grading not in _MODES:
        raise Unsupported("bad_config")
    return str(solving) if solving == grading else f"{solving}, and {grading} for grading"
