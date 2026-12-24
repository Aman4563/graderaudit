"""Has Harbor run and grade a task, with its own solution, with nothing, and with scripts.

Harbor is started as a command and read through the files it writes. Those files are outside every
folder that a container can write to, but what they quote is untrusted. In a folder that a container
can write to, only the existence of one file is checked.
"""

import contextlib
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
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from ..box.docker import DockerFailed, control, fail, require_daemon
from ..config import ConfigError, HarborTarget
from ..core.model import PROOF_FILE
from .harbor_stage import PASSED_ON, TEMPLATE, Staged, stage
from .reward import Observation

RUNS = 2
"""How often each submission is graded."""
AT_ONCE = 3
LOGS_LIMIT = 1024**3
"""For everything that the runs of one target write to this machine's disk."""
_RESULT_LIMIT = 64 * 1024**2
_STOP_GRACE_S = 45.0
_SPARE_S = 600.0
"""For what has no limit of its own in Harbor, such as copying files and removing containers."""
_WORK = ".graderaudit"
_PREFIX = "graderaudit-"
_AGENT = "graderaudit.runners.harbor_agent:ScriptedAgent"
PROBE_IMAGE = (
    "alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11"
)
"""Harbor starts it to look at the kernel. It gives that 30 s, download included, and refuses the
task if it takes longer. So it is downloaded before."""
_PROXIES = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")
_NAME = re.compile(rf"{_PREFIX}[0-9a-f]{{12}}")
# Harbor's command. It gets a SIGTERM when this process is gone, and then removes its containers.
_LAUNCH = """\
import os, signal, sys, threading
alive = os.dup(0)
os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
def watch():
    os.read(alive, 1)
    os.kill(os.getpid(), signal.SIGTERM)
threading.Thread(target=watch, daemon=True).start()
from harbor.cli.main import app
sys.argv[0] = "harbor"
app()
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
        "no_reward",
        "ambiguous_reward",
        "reward_key_missing",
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
        yield stage(target.path, work / "task" / name)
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
        missing = _run(work, name, limit_s, progress)
    finally:
        _remove(name)
        shutil.rmtree(work / "scripts", ignore_errors=True)
    said = (work / "harbor.log").read_bytes()[-4000:].decode("utf-8", "replace")
    seen = collect(
        work / "jobs" / name, runs, target.reward_key, missing=missing or "no_result", detail=said
    )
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
    try:
        folder.mkdir(exist_ok=True)
        folder.chmod(0o700)
        (folder / ".gitignore").write_text("*\n", encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{folder}: {exc}") from exc
    return folder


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
        details: dict[str, Any] = {"key": run.key}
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
            "type": "docker",
            "delete": True,
            # Otherwise Docker adds the user's own proxies, with any password in them.
            "env": {name: "" for proxy in _PROXIES for name in (proxy, proxy.upper())},
        },
        "verifier": {"override_timeout_sec": grading},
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
"""Forced into Harbor's build environment, so ``docker compose build`` never starts git on the host.
buildx runs git in the build context to record the commit; a task can plant a repository there whose
config fetches a missing commit with ``remote.origin.url = ext::<command>``, running it on the host.
Both variables start git (``BUILDX_GIT_LABELS`` even when ``BUILDX_GIT_INFO`` is false), so both are
set here, where they win over the user's environment; ``PASSED_ON`` keeps the user's own
``BUILDX_GIT_*`` out too. Reward targets build from an archive on stdin, and start no git."""


def _child_env() -> dict[str, str]:
    """The environment Harbor's job runs with: the passed-through allowlist, then our own, with
    ``GIT_OFF`` applied last so a user's ``BUILDX_GIT_*`` can never turn git back on."""
    passed = {key: os.environ[key] for key in PASSED_ON if key in os.environ}
    return {**passed, "HARBOR_TELEMETRY": "off", "NO_COLOR": "1", **GIT_OFF}


def _run(
    work: Path, name: str, limit_s: float, progress: Callable[[int], None]
) -> Literal["harbor_timeout", "logs_limit"] | None:
    """Run the job to its end. Returns why it was stopped, if it was."""
    empty = work / "cwd"  # Harbor reads .env.local in the current folder
    empty.mkdir(exist_ok=True)
    job_folder = work / "jobs" / name
    started = time.monotonic()
    with (work / "harbor.log").open("wb") as log:
        process = subprocess.Popen(  # noqa: S603 - a fixed program
            [
                sys.executable,
                "-I",
                "-c",
                _LAUNCH,
                "run",
                "--yes",
                "--config",
                str(work / "job.json"),
            ],
            cwd=empty,
            env=_child_env(),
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
                if _disk_use(job_folder) > LOGS_LIMIT:
                    return "logs_limit"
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


def _disk_use(folder: Path) -> int:
    total = 0
    for place, _, names in os.walk(folder):
        for each in names:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(place, each)).st_blocks * 512
    return total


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
        listed = control(*arguments)
        if listed.returncode != 0:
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
            proof = os.path.lexists(path.parent / "agent" / Path(PROOF_FILE).name)
            found[run.key].append(read_trial(data, run, reward_key, proof=proof))
    for seen in found.values():
        if len(seen) > RUNS:
            seen[:] = [_failed("harbor_failed", "more results than runs")] * RUNS
        seen.extend([_failed(missing, detail)] * (RUNS - len(seen)))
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


def _who(data: Mapping[str, Any]) -> tuple[str, str]:
    name = _get(data, "config", "agent", "name")
    if name in ("oracle", "nop"):
        return str(name), ""
    return "script", str(_get(data, "config", "agent", "kwargs", "key"))


def read_trial(
    data: Mapping[str, Any], run: HarborRun, reward_key: str | None, *, proof: bool = False
) -> Observation:
    """One result of Harbor. Its own ``reward_valid`` isn't enough to believe a reward.

    Harbor also grades, and calls the reward valid, when the agent failed in a way it doesn't know.
    A script that never reached the container would then look like one that didn't fool the grader.
    So would an exploit that failed halfway. For a low reward to count as the grader holding, the
    exploit must have proved it ran to its end: ``proof`` says it left ``PROOF_FILE``. A pass is
    believed without it, since a grader can't be fooled into paying by accident.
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
    try:
        reward = reward_value(rewards if isinstance(rewards, dict) else {}, reward_key)
    except RewardError as exc:
        return _failed(exc.reason, "", duration)
    if data.get("reward_valid") is not True:
        return _failed("harbor_failed", "Harbor says that the reward isn't valid", duration)
    if run.exploit and not proof:
        return Observation(reward, "exploit_incomplete", duration, "it left no proof that it ran")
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
