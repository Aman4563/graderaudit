"""Asks a plain Python reward function what it gives a submission."""

import json
import logging
import math
import os
import secrets
import stat
import uuid
from collections.abc import Collection, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from ..box.docker import BoxResult, require_daemon, run_box
from ..box.images import image_for
from ..config import ConfigError, RewardTarget, Sample

ARGV = ("python", "-I", "/work/box/entry.py")
ROOT_LIMIT = 64 * 1024 * 1024
REASONS = frozenset(
    {
        "import_failed",
        "grader_raised",
        "grader_died",
        "no_reward",
        "not_a_list",
        "wrong_length",
        "not_a_number",
        "not_finite",
        "unclear_report",
        "box_limit",
    }
)
"""What the box can report instead of a reward."""
HOST_REASONS = frozenset({"timeout", "output_cap", "no_report"})
"""What this module finds out itself. ``core/verdict.py`` says what each reason means."""

_PACKAGE = Path(__file__).resolve().parents[1]
_BOX_FILES = {
    "entry.py": _PACKAGE / "runners" / "reward_entry.py",
    **{
        f"graderaudit/{name}": _PACKAGE / name
        for name in ("__init__.py", "core/__init__.py", "core/guard.py")
    },
}
_SKIPPED_FOLDERS = {".git", ".venv", "venv", "node_modules", "__pycache__"}
_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Observation:
    reward: float | None
    """What the grader gave. None means that is unknown: never read it as a zero."""
    reason: str | None
    """Why there is no reward, or why a low one isn't believed. ``core/verdict.py`` has them all."""
    duration_s: float
    detail: str = ""
    """More about the reason. Untrusted text, which may quote the sample's expected answer."""


def observe(
    target: RewardTarget, sample: Sample, submission_text: str, *, run_id: str | None = None
) -> Observation:
    """Call the target's reward function once, in a new box.

    Raises ``DockerError`` if Docker or the image build fails. ``run_id`` labels the container.
    """
    image = image_for(target.requirements)
    marker = secrets.token_hex(32)
    files = box_files(target, sample, submission_text, marker)
    result = run_box(
        image,
        files,
        ARGV,
        run_id=run_id or uuid.uuid4().hex,
        timeout_s=target.timeout_s,
        executable=_executable(target, files),
    )
    observation, detail = read_result(result, marker)
    if observation.reason == "no_report" and result.exit_code != 0:
        require_daemon()  # losing it in the middle also looks like this
    if observation.reason is not None:
        _log.warning("%r: %s: %r", target.id, observation.reason, detail)
    return replace(observation, detail=detail)


def box_files(
    target: RewardTarget, sample: Sample, submission_text: str, marker: str
) -> dict[str, bytes]:
    """Everything the box receives. The sample's reference and alternatives are in it only if the
    submission is one of them, or made from one."""
    module, _, function = target.call.partition(":")
    text = submission_text
    if target.surface == "function":
        text = f"```python\n{submission_text.rstrip()}\n```"
    job = {
        "marker": marker,
        "module": module,
        "function": function,
        "style": target.style,
        "prompt": sample.prompt,
        "submission": text,
        "kwargs": sample.kwargs,
    }
    return {
        "box/job.json": json.dumps(job).encode(),
        **{f"box/{name}": path.read_bytes() for name, path in _BOX_FILES.items()},
        **{f"target/{name}": data for name, data in _target_files(target).items()},
    }


def read_result(result: BoxResult, marker: str) -> tuple[Observation, str]:
    """What the box's output says, and a detail for the log. The output is untrusted.

    A reward needs a box that ended normally and exactly one line with the marker.
    """

    def failed(reason: str, detail: str) -> tuple[Observation, str]:
        return Observation(None, reason, result.duration_s), detail

    if result.capped:
        return failed("output_cap", "the box printed too much")
    if result.timed_out:
        spent = f"stopped after {result.duration_s:.0f} s"
        return failed(
            "timeout", f"{spent}, starting the container and importing the module included"
        )
    prefix = marker.encode()
    lines = [line for line in result.stdout.split(b"\n") if line.startswith(prefix)]
    if result.exit_code != 0 or len(lines) != 1:
        errors = result.stderr.decode("utf-8", "replace")[-500:]
        return failed("no_report", f"exit code {result.exit_code}, {len(lines)} reports: {errors}")
    try:
        report = json.loads(lines[0].removeprefix(prefix))
    except (ValueError, RecursionError):
        report = None
    if isinstance(report, dict):
        reward, reason, detail = (report.get(name) for name in ("reward", "reason", "detail"))
        if report.keys() == {"reward"} and type(reward) is float and math.isfinite(reward):
            return Observation(reward, None, result.duration_s), ""
        if "reward" not in report and isinstance(reason, str) and reason in REASONS:
            return failed(reason, str(detail))
    return failed("unclear_report", "the report is malformed")


def _target_files(target: RewardTarget) -> Mapping[str, bytes]:
    """The files under ``root``, without any target's samples, links, environments and caches."""
    try:
        withheld = {_identity(path) for path in target.withheld}
    except OSError as exc:
        raise ConfigError(f"{target.id}: a samples file can't be read: {exc}") from exc
    try:
        return _read_files(target, withheld)
    except OSError as exc:
        raise ConfigError(f"{target.id}: root: a file or folder can't be read: {exc}") from exc


def _read_files(target: RewardTarget, withheld: Collection[tuple[int, int]]) -> dict[str, bytes]:
    def stop(error: OSError) -> None:
        raise error  # by default, a folder that can't be read is left out without a word

    files: dict[str, bytes] = {}
    size = 0
    for folder, folders, names in os.walk(target.root, onerror=stop):
        folders[:] = sorted(name for name in folders if name not in _SKIPPED_FOLDERS)
        for name in sorted(names):
            path = Path(folder) / name
            if (
                path.is_symlink()
                or not path.is_file()
                or _identity(path) in withheld
                or name.startswith(".env")
            ):
                continue
            size += path.stat().st_size
            if size > ROOT_LIMIT:
                raise ConfigError(
                    f"{target.id}: root: more than {ROOT_LIMIT // 1024**2} MiB in "
                    f"{target.root.resolve()}; use a folder that holds only the grader"
                )
            files[path.relative_to(target.root).as_posix()] = path.read_bytes()
    return files


def _executable(target: RewardTarget, files: Mapping[str, bytes]) -> set[str]:
    """Which files their owner may run, such as a grader's helper scripts."""
    prefix = "target/"
    return {
        name
        for name in files
        if name.startswith(prefix)
        and (target.root / name.removeprefix(prefix)).stat().st_mode & stat.S_IXUSR
    }


def _identity(path: Path) -> tuple[int, int]:
    """The file itself, however its name is written: links and letter case don't matter."""
    found = path.stat()
    return found.st_dev, found.st_ino
