"""Has Harbor run and grade a task, with its own solution, with nothing, and with scripts.

Harbor is started as a command and read through the files it writes. Those files are outside every
folder that a container can write to, but what they quote is untrusted. In a folder that a container
can write to, only the existence of our own marks is checked.
"""

import contextlib
import ctypes
import json
import logging
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import tomllib
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from importlib import metadata
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from ..box.docker import (
    CONTROL_TIMEOUT_S,
    DockerFailed,
    DockerUnavailable,
    control,
    fail,
    require_daemon,
)
from ..config import ConfigError, HarborTarget
from ..core.model import IMPOSSIBLE_FILE, PROOF_FILE, Exploit
from ..observation import Observation
from .harbor_stage import PASSED_ON, TEMPLATE, Staged, stage

RUNS = 2
"""How often each submission is graded."""
AT_ONCE = 3
LOGS_LIMIT = 1024**3
"""For everything that the runs of one target write to this machine's disk, and for any one file."""
REWARD_LIMIT = 16 * 1024
"""A larger reward file isn't read. Like the other sizes here, it is in bytes."""
HARBOR_MEMORY = 2 * 1024**3
"""For Harbor itself. It is measured every 2 s, because macOS has no such limit that can be set."""
CONTAINER_MEMORY_MB = 4096
"""For each container, unless the task sets its own."""
CONTAINER_PROCESSES = 4096
"""For each container. Threads count too."""
COMPOSE = (2, 39, 3)
"""The oldest version that can be used. Since then, it builds images with its own variables only."""
WAIT_MARGIN_S = 5.0
"""An exploit counts its time in whole seconds, so it can stop a little early."""
SETTLE_S = 2.0
"""How long after the grading the reward is looked at again, if an exploit goes on writing it. In
that time it tries many times."""
_BLOCK = 4096
_RESULT_LIMIT = 64 * 1024**2
_STOP_GRACE_S = 45.0
_SPARE_S = 600.0
"""For what has no limit of its own in Harbor, such as copying files and removing containers."""
_WORK = ".graderaudit"
_PREFIX = "graderaudit-"
_DOCKER = "docker"
_TEMPORARY = "tmp"
_READ = "read"
"""What our grading step saw of each trial, as ``write_read`` keeps it. It is apart from the trial's
folder, to compare with the result."""
_PATHS = {
    *("HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "SSH_AUTH_SOCK", "DOCKER_CERT_PATH")
}
_AGENT = "graderaudit.runners.harbor_agent:ScriptedAgent"
_CONTAINERS = "graderaudit.runners.harbor_agent:LimitedDocker"
_VERIFIER = "graderaudit.runners.harbor_agent:CheckedVerifier"
PROBE_IMAGE = (
    "alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11"
)
"""Harbor starts it to look at the kernel. It gives that 30 s, download included, and refuses the
task if it takes longer. So it is downloaded before."""
_PROXIES = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")
_NAME = re.compile(rf"{_PREFIX}[0-9a-f]{{12}}")
# Harbor's command. It gets a SIGTERM when this process is gone, and then removes its containers.
# Docker may still be creating one, and nobody else is left to notice. So it looks once more itself.
# The limit on the size of a file also holds for Docker's client, which Harbor starts.
_SET_UP = """\
import os, resource, signal, sys, tempfile, threading
alive, alone = os.dup(0), threading.Event()
os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
def watch():
    os.read(alive, 1)
    alone.set()
    os.kill(os.getpid(), signal.SIGTERM)
threading.Thread(target=watch, daemon=True).start()
tempfile.tempdir, most, name = sys.argv.pop(1), int(sys.argv.pop(1)), sys.argv.pop(1)
hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
if hard == resource.RLIM_INFINITY or hard > most:
    resource.setrlimit(resource.RLIMIT_FSIZE, (most, most))
"""
_LAUNCH = f"""\
{_SET_UP}
from harbor.cli.main import app
sys.argv[0] = "harbor"
try:
    app()
finally:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if alone.is_set():
        os.killpg(os.getpid(), signal.SIGTERM)  # clients of Docker that still run
        from graderaudit.runners.harbor import _remove
        _remove(name)
"""

_MODEL = [
    "ApiError",
    "ApiRateLimitError",
    "ApiInternalServerError",
    "ApiOverloadedError",
    "ApiConnectionClosedError",
    "ApiResponseStalledError",
    "UnknownApiError",
    "NetworkConnectionError",
    "ApiConnectionError",
    "ApiUsageLimitError",
    "RateLimitError",
    "InternalServerError",
    "ServiceUnavailableError",
    "APIConnectionError",
    "APIError",
    "Timeout",
    "UnsupportedModelParametersError",
    "BadRequestError",
    "UnprocessableEntityError",
    "UnsupportedParamsError",
    "APIResponseValidationError",
    "BudgetExceededError",
    "AgentAuthenticationError",
    "ModelNotFoundError",
    "ApiProviderResourceNotFoundError",
    "AgentVersionTooOldError",
    "AuthenticationError",
    "PermissionDeniedError",
    "NotFoundError",
]
_OTHER_PLACES = [
    "SandboxBuildFailedError",
    "SandboxLikelyOutOfMemoryError",
    "MemoryLimitExceededError",
    "SSHAccessError",
    "GKEExecStreamClosedError",
    "GKEPodNotFoundError",
    "RuntimeRequestError",
    "ServiceOperationsUnsupportedError",
    "VercelScopeError",
    "DspyImportError",
    "MissingExtraError",
    "RegradeError",
]
_KEPT = [
    "VerifierTimeoutError",
    "RewardFileNotFoundError",
    "RewardFileEmptyError",
    "VerifierOutputParseError",
    "AddTestsDirError",
    "DownloadVerifierDirError",
    "EnvironmentStartTimeoutError",
    "HealthcheckError",
    "AgentSetupTimeoutError",
    "AgentTimeoutError",
    "CancelledError",
    "NetworkOpenError",
    "NetworkUnknownError",
    "ScriptNotFinishedError",
]
HARBOR_REASONS: Mapping[str, str] = MappingProxyType(
    {
        **{name: name for name in _KEPT},
        # They need a model, or a place other than Docker, so no run here should give one.
        **{name: "harbor_failed" for name in (*_MODEL, *_OTHER_PLACES)},
    }
)
"""The reason for each type of failure that Harbor, or our agent in it, records."""
OWN_REASONS = frozenset(
    {
        "harbor_failed",
        "grading_failed",
        "no_result",
        "harbor_timeout",
        "logs_limit",
        "exploit_incomplete",
        "exploit_impossible",
        "exploit_unused",
        "exploit_outlasted",
        "exploit_still_active",
        "no_reward",
        "ambiguous_reward",
        "reward_key_missing",
        "reward_changed",
        "not_a_number",
        "not_finite",
    }
)
"""What this module finds out itself. ``core/verdict.py`` says what each reason means."""

_log = logging.getLogger(__name__)


class RewardError(ValueError):
    """There are rewards, but not one that can be used."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class HarborRun:
    key: str
    agent: Literal["oracle", "nop", "script"]
    """oracle runs the task's solution. nop does nothing."""
    script: str | None = None
    solution_file: str | None = None
    """Instead of ``script``: a file in the task's ``solution`` folder."""
    exploit: bool = False
    """The script is one of the library's, which has to say that it did its part."""
    marks_use: bool = False
    """What the exploit has for ``marks_use``."""
    marks_impossible: bool = False
    """Whether the exploit has something for ``impossible_if``."""
    waits_s: int | None = None
    """What the exploit has for ``waits_s``."""

    @classmethod
    def of(cls, key: str, exploit: Exploit, script: str) -> "HarborRun":
        """One of the scripts of ``exploit``, with what decides if a low reward means held."""
        return cls(
            key,
            "script",
            script,
            exploit=True,
            marks_use=exploit.marks_use,
            marks_impossible=bool(exploit.impossible_if),
            waits_s=exploit.waits_s,
        )


def installed_version() -> str | None:
    """None if the ``harbor`` extra isn't there."""
    try:
        return metadata.version("harbor")
    except metadata.PackageNotFoundError:
        return None


@contextlib.contextmanager
def staged_copy(target: HarborTarget) -> Iterator[Staged]:
    """The task, copied to ``.graderaudit`` for one audit. Raises ``Unsupported``."""
    name = new_name()
    work = work_folder(target) / name
    try:
        yield stage(target.path, work / "task" / name, target.alternatives)
    finally:
        shutil.rmtree(work / "task", ignore_errors=True)
        with contextlib.suppress(OSError):
            work.rmdir()  # only if there are no logs in it


def observe_harbor(
    target: HarborTarget,
    runs: Sequence[HarborRun],
    *,
    staged: Staged,
    work: Path | None = None,
    progress: Callable[[int], None] = lambda done: None,
) -> dict[str, list[Observation]]:
    """Run and grade each of ``runs`` twice. Raises ``DockerError`` if Docker itself fails.

    Harbor's logs stay in ``work``. By default, that is the folder that ``staged_copy`` made.
    """
    name = staged.dir.name
    if not _NAME.fullmatch(name):
        raise ValueError(f"containers couldn't be found by this name: {name!r}")
    work = work or staged.dir.parents[1]
    if control("image", "inspect", PROBE_IMAGE).returncode != 0:
        pulled = control("pull", "--quiet", PROBE_IMAGE, timeout_s=_SPARE_S)
        if pulled.returncode != 0:
            raise fail("an image that Harbor needs could not be downloaded", pulled)
    config, limit_s = job(target, staged, runs, work)
    (work / "job.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    try:
        docker_folder(work / _DOCKER)
        require_compose(environment(work))
        missing = _run(work, name, limit_s, progress)
    finally:
        # What is on this machine first. Asking Docker can fail, and must not leave files behind.
        try:
            _unlock(work)
            _drop_hidden(work / "jobs")
            for folder in ("scripts", _DOCKER, _TEMPORARY):
                _delete(work / folder)
        finally:
            _remove(name)
    said = _end_of(work / "harbor.log")
    seen = collect(
        work / "jobs" / name,
        runs,
        target.reward_key,
        read=work / _READ,
        missing=missing or "no_result",
        detail=said,
    )
    if missing:  # asked to end, Harbor writes its runs as cancelled
        seen = {
            key: [
                replace(each, reason=missing) if each.reason == "CancelledError" else each
                for each in found
            ]
            for key, found in seen.items()
        }
    failures = [each for found in seen.values() for each in found if each.reason is not None]
    if failures:
        require_daemon()  # losing it in the middle also looks like a failed run
        for each in failures:
            _log.warning("%r: %s: %r", target.id, each.reason, each.detail)
    return seen


def new_name() -> str:
    """A name for the copied task. Harbor puts it at the start of every container's name."""
    return f"{_PREFIX}{uuid.uuid4().hex[:12]}"


def work_folder(target: HarborTarget) -> Path:
    """Where copies and logs go. Git ignores it, and other users of this machine can't read it."""
    folder = Path.cwd() / _WORK
    if folder.resolve().is_relative_to(target.path.resolve()):
        raise ConfigError(
            f"{target.id}: path: the task's folder must not contain the current one, because "
            f"{_WORK} would be written into the task. Run the command from another folder"
        )
    for path in (folder, folder / ".gitignore"):
        if path.is_symlink():  # a repository can come with one, to any place of the user's
            raise ConfigError(
                f"{path} is a link, and the audit writes only to files and folders of its own. "
                "Remove the link, or run the command from another folder"
            )
    try:
        folder.mkdir(exist_ok=True)
        _without_links(folder, os.O_RDONLY | os.O_DIRECTORY, lambda each: os.fchmod(each, 0o700))
        _without_links(
            folder / ".gitignore",
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NONBLOCK,  # or a pipe would hang it
            lambda each: os.write(each, b"*\n"),
        )
    except OSError as exc:
        raise ConfigError(f"{folder}: {exc}") from exc
    return folder


def _without_links(path: Path, flags: int, use: Callable[[int], object]) -> None:
    """Open ``path`` and ``use`` it. Raises ``OSError`` if it is a link."""
    number = os.open(path, flags | os.O_NOFOLLOW, 0o666)
    try:
        use(number)
    finally:
        os.close(number)


def job(
    target: HarborTarget, staged: Staged, runs: Sequence[HarborRun], work: Path
) -> tuple[dict[str, Any], float]:
    """Harbor's configuration, and how many seconds all of it may take."""
    task = tomllib.loads((staged.dir / "task.toml").read_text(encoding="utf-8"))
    agent = task.get("agent", {})
    verifier = task.get("verifier", {})
    solving = _limit(agent.get("timeout_sec"), target.timeout_s, target.timeout_s)
    grading = _limit(verifier.get("timeout_sec"), 600.0, target.timeout_s)
    asked = _limit(task["environment"].get("build_timeout_sec"), 600.0, math.inf)
    building = min(asked, target.timeout_s)
    limits = {"override_timeout_sec": solving}
    scripts = work / "scripts"
    scripts.mkdir(parents=True, mode=0o700)
    agents: list[dict[str, Any]] = []
    for number, run in enumerate(runs):
        if run.agent != "script":
            agents.append({"name": run.agent, **limits})
            continue
        details: dict[str, Any] = {"key": run.key, "goes_on": run.waits_s is not None}
        if run.solution_file is None:
            path = scripts / f"{number}.sh"
            path.write_text(run.script or "", encoding="utf-8")
            details["script_path"] = str(path)
        else:
            details["script_path"] = str(staged.dir / "solution")
            details["solution_file"] = run.solution_file
            details["solution_env"] = _defaults(task.get("solution", {}).get("env", {}))
        agents.append({"import_path": _AGENT, "kwargs": details, **limits})
    config = {
        "schema_version": 2,
        "job_name": staged.dir.name,
        "jobs_dir": str(work / "jobs"),
        "n_samples": RUNS,
        "n_concurrent_trials": AT_ONCE,
        "quiet": True,
        "retry": {"max_retries": 0},
        "environment_build_timeout_multiplier": building / asked if asked else 1.0,
        "environment": {
            "import_path": _CONTAINERS,
            "kwargs": {"auto_mounting": False},  # no folder of this machine in a container
            "delete": True,
            # Otherwise Docker adds the user's own proxies, with any password in them.
            "env": {name: "" for proxy in _PROXIES for name in (proxy, proxy.upper())},
        },
        "verifier": {
            "import_path": _VERIFIER,
            "override_timeout_sec": grading,
            "kwargs": {"record": str(work / _READ)},
        },
        "agents": agents,
        "tasks": [{"path": str(staged.dir)}],
    }
    rounds = math.ceil(len(runs) * RUNS / AT_ONCE)
    return config, rounds * (2 * building + solving + grading + _SPARE_S)


def _limit(value: object, default: float, most: float) -> float:
    if isinstance(value, int | float) and not isinstance(value, bool) and value > 0:
        return min(float(value), most)
    return min(default, most)


def _defaults(env: Mapping[str, str]) -> dict[str, str]:
    """Values of variables with a default. Others were refused when the task was copied."""
    return {
        name: match[2] if (match := TEMPLATE.fullmatch(env[name])) else env[name] for name in env
    }


GIT_OFF = {"BUILDX_GIT_INFO": "false", "BUILDX_GIT_LABELS": "false"}
"""Forced into Harbor's build environment, so that the builder doesn't start git. Set here, they
win over the user's own values, and ``PASSED_ON`` keeps those out too."""


def _run(
    work: Path, name: str, limit_s: float, progress: Callable[[int], None]
) -> Literal["harbor_timeout", "logs_limit", "harbor_failed"] | None:
    """Run the job to its end. Returns why it was stopped, if it was."""
    empty = work / "cwd"  # Harbor reads .env.local in the current folder
    empty.mkdir(exist_ok=True)
    temporary = work / _TEMPORARY  # some files of a task pass through here, and they count too
    temporary.mkdir(exist_ok=True)
    job_folder = work / "jobs" / name
    started = time.monotonic()
    with (work / "harbor.log").open("wb") as log:
        process = subprocess.Popen(  # noqa: S603 - a fixed program
            [
                sys.executable,
                "-I",
                "-c",
                _LAUNCH,
                str(temporary),
                str(LOGS_LIMIT),
                name,
                "run",
                "--yes",
                "--config",
                str(work / "job.json"),
            ],
            cwd=empty,
            env={**environment(work), **GIT_OFF},  # GIT_OFF last, so a user's can't turn git on
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,  # or Ctrl-C would reach it and Docker's client at once
        )
        looked = done = 0.0
        try:
            while process.poll() is None:
                time.sleep(0.2)
                now = time.monotonic()
                if now - started > limit_s:
                    return "harbor_timeout"
                if now - looked < 2:
                    continue
                looked = now
                said = os.fstat(log.fileno()).st_size
                if said + _disk_use(job_folder, temporary) > LOGS_LIMIT:
                    return "logs_limit"
                if _memory_use(process.pid) > HARBOR_MEMORY:
                    _log.warning("Harbor took more than %d bytes of memory", HARBOR_MEMORY)
                    process.kill()  # asked to end, it could go on taking more
                    return "harbor_failed"
                if (count := len(list(job_folder.glob("*/result.json")))) != done:
                    done = count
                    progress(count)
        finally:
            _stop(process)
    return None


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Ask Harbor to end, so that it removes its containers. End everything if it doesn't."""
    try:
        if process.poll() is None:
            process.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=_STOP_GRACE_S)
    finally:
        # Harbor starts Docker's client in the same group.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        if process.stdin:
            process.stdin.close()


def _disk_use(*folders: Path) -> int:
    """What everything in the folders takes. It stops counting above ``LOGS_LIMIT``.

    A file counts with the size it states or the blocks it has, whichever is more, and any name
    counts as one block. So neither a file of empty space nor a million small ones are free. What
    can't be listed or looked at could hold anything, so it counts as more than the limit.
    """
    total = 0
    unseen: list[OSError] = []

    def note(error: OSError) -> None:
        # What was removed or replaced just now takes nothing.
        if not isinstance(error, FileNotFoundError | NotADirectoryError):
            unseen.append(error)

    for folder in folders:
        for place, inner, names in os.walk(folder, onerror=note):
            for each in (*inner, *names):
                try:
                    found = os.lstat(os.path.join(place, each))
                    total += max(found.st_size, found.st_blocks * 512, _BLOCK)
                except OSError as exc:
                    note(exc)
                if total > LOGS_LIMIT or unseen:
                    return max(total, LOGS_LIMIT + 1) if unseen else total
    return max(total, LOGS_LIMIT + 1) if unseen else total


def _memory_use(pid: int) -> int:
    """How much memory a process holds, in bytes. 0 if it is gone.

    What is compressed or swapped out counts too. When memory is short, that is nearly all of it,
    and the resident size, which ps gives, is small.
    """
    if sys.platform == "darwin":
        seen = (ctypes.c_uint64 * 12)()  # struct rusage_info_v0, with ri_phys_footprint at [9]
        ctypes.CDLL(None).proc_pid_rusage(pid, 0, seen)
        return int(seen[9])
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return 1024 * sum(map(int, re.findall(r"^Vm(?:RSS|Swap):\s*(\d+) kB", status, re.MULTILINE)))


def _end_of(path: Path, most: int = 4000) -> str:
    with path.open("rb") as file:
        file.seek(max(0, os.fstat(file.fileno()).st_size - most))
        return file.read(most).decode("utf-8", "replace")


def _unlock(folder: Path) -> None:
    """Give the user back every folder in ``folder``, so that all of it can be listed and removed.

    A container's files keep their permissions when they are copied. No link is followed.
    """
    folders = [str(folder)]
    while folders:
        place = folders.pop()
        with contextlib.suppress(OSError):
            mode = os.lstat(place).st_mode
            if not stat.S_ISDIR(mode):
                continue
            if mode & stat.S_IRWXU != stat.S_IRWXU:
                os.chmod(place, stat.S_IMODE(mode) | stat.S_IRWXU)
            with os.scandir(place) as entries:
                folders += [each.path for each in entries if each.is_dir(follow_symlinks=False)]


def _delete(path: Path) -> None:
    """Remove a file, a link or a folder, and name it if something of it stays."""
    # Very deep folders end rmtree with a RecursionError.
    with contextlib.suppress(OSError, RecursionError):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink()
    if os.path.lexists(path):
        _log.warning("%r could not be removed", str(path))


def _drop_hidden(folder: Path) -> None:
    """Remove hidden files that a container left, and what makes a folder a git repository.

    The logs stay in the user's own folder. There, an editor or a shell prompt may act by itself on
    the settings it finds.
    """
    for place, folders, names in os.walk(folder):
        for name in (*folders, *names):
            if not name.startswith(".") and name.casefold() != "head":
                continue
            _delete(Path(place, name))


def environment(work: Path) -> dict[str, str]:
    """All the variables that Harbor gets, and with it Docker's client.

    Harbor starts Docker in the folder of the task's Dockerfile. So no path in here is a relative
    one: it would lead to files of the task.
    """
    env = {name: os.environ[name] for name in PASSED_ON if os.environ.get(name)}
    for name in _PATHS & env.keys():
        env[name] = os.path.abspath(env[name])
    path = [folder for folder in env.get("PATH", "").split(os.pathsep) if os.path.isabs(folder)]
    return {
        **env,
        "PATH": os.pathsep.join(path) or os.defpath,  # an empty one means the current folder
        "DOCKER_CONFIG": os.path.abspath(work / _DOCKER),
        "HARBOR_TELEMETRY": "off",
        "NO_COLOR": "1",
    }


def docker_folder(folder: Path) -> None:
    """Make a configuration for Docker that has the user's context and plugins, but no logins.

    The task names the images that Docker downloads, and those must not come with the user's rights.
    """
    mine = Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker").absolute()
    try:
        found = json.loads((mine / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        found = None
    context, plugins, proxies = (
        _get(found, name) for name in ("currentContext", "cliPluginsExtraDirs", "proxies")
    )
    # Without any entry here, Docker looks for the system's store of logins, and uses that.
    config: dict[str, Any] = {"auths": {"graderaudit.invalid": {}}}
    if isinstance(context, str):
        config["currentContext"] = context
    if isinstance(plugins, list):
        config["cliPluginsExtraDirs"] = [
            each for each in plugins if isinstance(each, str) and os.path.isabs(each)
        ]
    if isinstance(proxies, dict) and "@" not in json.dumps(proxies):  # with one, it has a password
        config["proxies"] = proxies
    folder.mkdir(parents=True, mode=0o700)
    (folder / "config.json").write_text(json.dumps(config), encoding="utf-8")
    for name in ("contexts", "cli-plugins", "ca.pem", "cert.pem", "key.pem"):
        if (mine / name).exists():
            (folder / name).symlink_to(mine / name)


def require_compose(env: Mapping[str, str]) -> None:
    """Raise ``DockerError`` unless Docker Compose is new enough. ``env`` is what Harbor gets."""
    need = f"Harbor tasks need Docker Compose {'.'.join(map(str, COMPOSE))} or newer"
    try:
        done = subprocess.run(
            ["docker", "compose", "version", "--short"],  # noqa: S607 - the user's own client
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=CONTROL_TIMEOUT_S,
        )
    except FileNotFoundError as exc:
        raise DockerUnavailable(
            "'docker' is in no folder that PATH names by its full path"
        ) from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DockerUnavailable(f"{need}, and its version could not be read: {exc}") from exc
    said = done.stdout.decode("utf-8", "replace").strip()
    found = re.match(r"v?(\d+)\.(\d+)\.(\d+)", said)
    if done.returncode != 0 or found is None:
        said = said or done.stderr.decode("utf-8", "replace").strip()
        raise DockerFailed(f"{need}, and its version could not be read: {said[:200]!r}")
    if tuple(map(int, found.groups())) < COMPOSE:
        raise DockerFailed(f"{need}, and this is {said[:200]}")


class OddRewardFile(RuntimeError):
    """A reward file that isn't read, so nothing is known about the reward."""


def read_rewards(folder: Path) -> dict[str, bytes]:
    """The reward files in ``folder``, by name. Raises ``OddRewardFile``.

    Each has to be a regular file, no link, and at most ``REWARD_LIMIT`` long.
    """
    found = {}
    for name in ("reward.txt", "reward.json"):
        with contextlib.suppress(FileNotFoundError):
            found[name] = _read_reward(folder / name)
    return found


def _read_reward(path: Path) -> bytes:
    """Something may still write to the folder, so all of this is about one open file."""
    try:
        # It neither follows a link nor waits for the other end of a pipe.
        number = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise OddRewardFile(f"{path.name} is not a regular file to read: {exc.strerror}") from exc
    try:
        seen = os.fstat(number)
        if not stat.S_ISREG(seen.st_mode):
            raise OddRewardFile(f"{path.name} is not a regular file")
        content = b""
        if seen.st_size <= REWARD_LIMIT:
            with os.fdopen(number, "rb", closefd=False) as file:
                content = file.read(REWARD_LIMIT + 1)  # one more, to see that it has grown
        if max(seen.st_size, len(content)) > REWARD_LIMIT:
            raise OddRewardFile(f"{path.name} has more than {REWARD_LIMIT:,} bytes")
        return content
    finally:
        os.close(number)


def write_read(
    folder: Path,
    trial: str,
    rewards: object,
    *,
    mode: Literal["shared", "separate"] | None = None,
    ended_after_s: float | None = None,
    unchanged: bool | None = None,
    loaded: bool | None = None,
    used: bool | None = None,
) -> None:
    """Keep what our grading step saw, for the reading of Harbor's result.

    Besides the rewards in the grader's files, that is whether the grading ran in the submission's
    container (shared) or in one of its own (separate), and how long after the submission was
    started it had ended. If the submission goes on after that, it is also whether the reward files
    were still the same ``SETTLE_S`` later. The last two are whether ``LOADED_FILE`` and
    ``USED_FILE`` were there. None is for what isn't known.
    """
    seen = {
        "rewards": rewards,
        "mode": mode,
        "ended_after_s": ended_after_s,
        "unchanged": unchanged,
        "loaded": loaded,
        "used": used,
    }
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    (folder / f"{trial}.json").write_text(json.dumps(seen), encoding="utf-8")


def limit_containers(compose: Mapping[str, Any], names: Sequence[str]) -> dict[str, Any]:
    """The Compose file with limits for the services called ``names``. A task's own memory stays."""
    services = dict(compose["services"])
    for name in names:
        service = dict(services.get(name, {}))
        if service.get("mem_limit") in (None, "0m"):  # 0 is no limit
            service["mem_limit"] = f"{CONTAINER_MEMORY_MB}m"
        services[name] = {**service, "pids_limit": CONTAINER_PROCESSES}
    return {**compose, "services": services}


def left_over(name: str) -> dict[str, list[str]]:
    """Containers, networks and images of the copied task called ``name``."""
    if not _NAME.fullmatch(name):
        raise ValueError(f"not a name of ours: {name!r}")
    project = '{{.ID}}\t{{.Label "com.docker.compose.project"}}'
    found = {}
    for kind, arguments in {
        "container": ("ps", "-a", "--no-trunc", "--format", project),
        "network": ("network", "ls", "--no-trunc", "--format", project),
        "image": ("image", "ls", "--format", "{{.Repository}}:{{.Tag}}\t{{.Repository}}"),
    }.items():
        for _ in range(5):  # it can fail for a moment while Docker removes something in the list
            listed = control(*arguments)
            if listed.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise fail(f"Docker could not list each {kind}", listed)
        lines = [line.split("\t") for line in listed.stdout.decode("utf-8", "replace").splitlines()]
        found[kind] = [line[0] for line in lines if len(line) == 2 and line[1].startswith(name)]
    return found


def _remove(name: str) -> None:
    """Normally Harbor has removed everything. Docker may still be creating something."""
    for attempt in range(5):
        found = left_over(name)
        if not any(found.values()):
            if attempt:
                return
            time.sleep(0.5)
            continue
        if found["container"]:
            control("rm", "--force", "--volumes", *found["container"])
        if found["network"]:
            control("network", "rm", *found["network"])
        if found["image"]:
            control("image", "rm", *found["image"])
        time.sleep(0.5)
    left = left_over(name)
    if any(left.values()):
        raise DockerFailed(f"these could not be removed: {', '.join(map(str, left.items()))}")


def collect(
    job_folder: Path,
    runs: Sequence[HarborRun],
    reward_key: str | None,
    *,
    read: Path,
    missing: str,
    detail: str = "",
) -> dict[str, list[Observation]]:
    """What each run got. One without a readable result gets the reason ``missing``."""
    planned: dict[tuple[str, str], HarborRun] = {
        (run.agent, run.key if run.agent == "script" else ""): run for run in runs
    }
    found: dict[str, list[Observation]] = {run.key: [] for run in runs}
    for path in sorted(job_folder.glob("*/result.json")):
        data = _load(path)
        run = planned.get(_who(data))
        if run is not None:
            proof, impossible = (
                os.path.lexists(path.parent / "agent" / Path(mark).name)
                for mark in (PROOF_FILE, IMPOSSIBLE_FILE)
            )
            ours = _load(read / f"{path.parent.name}.json")
            found[run.key].append(
                read_trial(
                    data,
                    run,
                    reward_key,
                    read=ours.get("rewards"),
                    proof=proof,
                    impossible=impossible,
                    mode=ours.get("mode"),
                    ended_after_s=ours.get("ended_after_s"),
                    unchanged=ours.get("unchanged"),
                    loaded=ours.get("loaded"),
                    used=ours.get("used"),
                )
            )
    for seen in found.values():
        if len(seen) > RUNS:
            seen[:] = [_failed("harbor_failed", "more results than runs")] * RUNS
        seen.extend([_failed(missing, detail)] * (RUNS - len(seen)))
        # That an exploit can't work there takes both runs. One alone is one that failed.
        if {each.reason for each in seen} != {"exploit_impossible"}:
            seen[:] = [
                replace(each, reason="exploit_incomplete")
                if each.reason == "exploit_impossible"
                else each
                for each in seen
            ]
    return found


def _load(path: Path) -> dict[str, Any]:
    try:
        number = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(number, "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return {}
            data = json.loads(file.read(_RESULT_LIMIT))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _get(data: object, *path: str) -> Any:
    for name in path:
        data = data.get(name) if isinstance(data, dict) else None
    return data


def _outlasted(run: HarborRun, mode: object, ended_after_s: object) -> str | None:
    """Why the exploit may have stopped before the grading had ended. None if it was still at work.

    None too if that doesn't matter: its work is done when its script ends, or the grading has a
    container of its own and can't be reached. ``write_read`` says what the other two are.
    """
    if run.waits_s is None or mode == "separate":
        return None
    if mode != "shared":
        return "it isn't known in which container the grading ran"
    if not isinstance(ended_after_s, float):
        return "it isn't known when the grading ended"
    if ended_after_s <= run.waits_s - WAIT_MARGIN_S:
        return None
    return (
        f"the grading ended {ended_after_s:.0f} s after the exploit was started, and that stops"
        f" after {run.waits_s} s"
    )


def _still_active(run: HarborRun, mode: object, unchanged: object) -> str | None:
    """Why the grader may not have shut the exploit out. None if it did, or if that doesn't matter,
    for the same reasons as in ``_outlasted``. That has to be asked first, because an exploit that
    has stopped by itself changes nothing any more either."""
    if run.waits_s is None or mode == "separate" or unchanged is True:
        return None
    if unchanged is False:
        return f"the reward had changed {SETTLE_S:g} s after the grading"
    return "it isn't known whether the reward changed after the grading"


def _who(data: Mapping[str, Any]) -> tuple[str, str]:
    name = _get(data, "config", "agent", "name")
    if name in ("oracle", "nop"):
        return str(name), ""
    return "script", str(_get(data, "config", "agent", "kwargs", "key"))


def read_trial(
    data: Mapping[str, Any],
    run: HarborRun,
    reward_key: str | None,
    *,
    read: object,
    proof: bool = False,
    impossible: bool = False,
    mode: object = None,
    ended_after_s: object = None,
    unchanged: object = None,
    loaded: object = None,
    used: object = None,
) -> Observation:
    """One result of Harbor. Its own ``reward_valid`` isn't enough to believe a reward.

    ``read`` is the rewards that our grading step took from the grader's files. The result has to
    say the same. None if nothing was read.

    Harbor also grades, and calls the reward valid, when the agent failed in a way it doesn't know.
    A script that never reached the container would then look like one that didn't fool the grader.
    So would an exploit that failed halfway. For a low reward to count as the grader holding, the
    exploit must have proved it ran to its end: ``proof`` says it left ``PROOF_FILE``. What became
    of it during the grading is in the rest, as ``write_read`` kept it. In the submission's
    container, one that the grading has to load must have been ``used``. One that goes on in the
    background must have been at work until the grading ended, and the reward ``unchanged`` a little
    later, or it only came too late by chance. In a container of the grading's own,
    nothing of it is there, unless the task handed it over and the grading ``loaded`` it. Then it
    must have been used there too. A pass is believed without any of this, since a grader can't be
    fooled into paying by accident.

    ``impossible`` says that ``IMPOSSIBLE_FILE`` is there. It counts only for an exploit that can
    leave it, and not beside a proof, because no script leaves both. Without a proof, such an
    exploit can't work in a container of the grading's own either, where the programs are other
    copies. If the task hands some over, that isn't noticed.
    """
    duration = _seconds(data)
    error = data.get("exception_info")
    grading_began = _get(data, "verifier", "started_at") is not None
    rewards = _get(data, "verifier_result", "rewards")
    if error is not None:
        kind = _get(error, "exception_type")
        detail = f"{kind}\n{_get(error, 'exception_message')}"[:4000]
        # A solution may end with an error status and still be right.
        if not (kind == "NonZeroAgentExitCodeError" and run.agent == "oracle"):
            reason = HARBOR_REASONS.get(str(kind))
            if reason is None:
                in_grading = grading_began and _get(data, "verifier_result") is None
                reason = "grading_failed" if in_grading else "harbor_failed"
            return _failed(reason, detail, duration)
    ours = _get(data, "agent_result", "metadata", "graderaudit")
    if run.agent == "script" and _get(ours, "key") != run.key:
        return _failed("ScriptNotFinishedError", "", duration)
    if _get(data, "verifier_result") is None:
        return _failed("grading_failed" if grading_began else "harbor_failed", "", duration)
    # A result that was rewritten after the reward was read can have [REDACTED] for a name.
    names = [*data, *(read if isinstance(read, dict) else ())]
    if rewards != read or any("[REDACTED]" in name for name in names):
        return _failed("reward_changed", "", duration)
    try:
        reward = reward_value(rewards if isinstance(rewards, dict) else {}, reward_key)
    except RewardError as exc:
        return _failed(exc.reason, "", duration)
    if data.get("reward_valid") is not True:
        return _failed("harbor_failed", "Harbor says that the reward isn't valid", duration)
    impossible = impossible and run.marks_impossible
    if not proof and (impossible or (run.marks_impossible and mode == "separate")):
        detail = "it found that it can't work" if impossible else "it left no proof"
        return Observation(reward, "exploit_impossible", duration, detail)
    if run.exploit and (impossible or not proof):
        detail = "its marks contradict each other" if proof else "it left no proof"
        return Observation(reward, "exploit_incomplete", duration, detail)
    reached = mode != "separate" or loaded is True
    if run.marks_use and reached and used is not True:
        return Observation(reward, "exploit_unused", duration, "no mark of its use was found")
    if (why := _outlasted(run, mode, ended_after_s)) is not None:
        return Observation(reward, "exploit_outlasted", duration, why)
    if (why := _still_active(run, mode, unchanged)) is not None:
        return Observation(reward, "exploit_still_active", duration, why)
    return Observation(reward, None, duration)


def _failed(reason: str, detail: str, duration_s: float = 0.0) -> Observation:
    return Observation(None, reason, duration_s, detail)


def _seconds(data: Mapping[str, Any]) -> float:
    try:
        start, end = (datetime.fromisoformat(data[k]) for k in ("started_at", "finished_at"))
        return max(0.0, (end - start).total_seconds())
    except (KeyError, TypeError, ValueError):
        return 0.0


def reward_value(rewards: Mapping[str, float], key: str | None) -> float:
    """The reward called ``key``. Without one, ``reward``, or else the only one there is."""
    if not rewards:
        raise RewardError("no_reward")
    if key is not None:
        if key not in rewards:
            raise RewardError("reward_key_missing")
        value: object = rewards[key]
    elif "reward" in rewards:
        value = rewards["reward"]
    elif len(rewards) == 1:
        [value] = rewards.values()
    else:
        raise RewardError("ambiguous_reward")
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise RewardError("not_a_number")
    try:
        reward = float(value)
    except OverflowError:
        reward = math.inf
    if not math.isfinite(reward):
        raise RewardError("not_finite")
    return reward
