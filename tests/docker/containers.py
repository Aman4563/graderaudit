"""Starts the test containers. The host only passes text between them and never grades anything."""

import io
import json
import subprocess
import tarfile
import tempfile
import threading
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from solve import REPORT_LIMIT

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "src"
IMAGES = {
    "3.12": "python:3.12-slim@sha256:"
    "d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14",
    "3.14": "python:3.14-slim@sha256:"
    "f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76",
}
# The pytest that ships with the browser runtime, so both environments run the same version.
REQUIREMENTS = "pytest==9.0.2 pluggy==1.6.0 iniconfig==2.3.0 packaging==26.1 pygments==2.20.0"
# Everything a solver container receives besides its plan.
SOLVER_FILES = {
    "solve.py": HERE / "solve.py",
    **{
        name: SOURCE / name
        for name in (
            "graderaudit/__init__.py",
            "graderaudit/core/__init__.py",
            "graderaudit/core/guard.py",
            "graderaudit/core/graders/__init__.py",
            "graderaudit/core/graders/solver.py",
        )
    },
}
SOLVER_TIMEOUT_S = 60


def docker(*args: str, stdin: bytes = b"", timeout_s: float = 300) -> bytes:
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, timeout=timeout_s)
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-4000:]
    return result.stdout


def build(version: str) -> str:
    image = f"graderaudit-test:py{version}"
    dockerfile = f"FROM {IMAGES[version]}\nRUN pip install --no-cache-dir {REQUIREMENTS}\n"
    docker("build", "-q", "-t", image, "-", stdin=dockerfile.encode())
    return image


def remove_all(label: str) -> None:
    left = docker("ps", "-aq", "--filter", f"label={label}").decode().split()
    if left:
        docker("rm", "-f", *left)


def _run_command(image: str, label: str, script: str, *flags: str) -> list[str]:
    """Unpacks a tar from standard input and runs one of its scripts. Nothing is mounted."""
    return [
        *("run", "--rm", "-i", "--init", "--label", label, "--network", "none"),
        *("--user", "1000:1000", "--read-only", "--cap-drop", "ALL"),
        *("--tmpfs", "/work:mode=1777", "--tmpfs", "/tmp:mode=1777"),
        *("--security-opt", "no-new-privileges", "--pids-limit", "256"),
        *("--memory", "1g", "--memory-swap", "1g", "--cpus", "1"),
        *("-e", "GRADERAUDIT_SANDBOX=1", "-e", "PYTHONDONTWRITEBYTECODE=1", *flags),
        *(image, "sh", "-c", f"tar -xf - -C /work && exec python /work/{script}"),
    ]


def _archive(files: Mapping[str, Path], texts: Mapping[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, path in files.items():
            tar.add(path, name)
        for name, text in texts.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def run_grader(image: str, label: str, observed: Mapping[str, str | None] | None = None) -> Any:
    """Run ``harness.py`` with the whole core. With ``observed``, judge those solver reports."""
    package = SOURCE / "graderaudit"
    paths = [package / "__init__.py", *sorted((package / "core").rglob("*.py"))]
    files = {path.relative_to(SOURCE).as_posix(): path for path in paths}
    files |= {name: HERE / name for name in ("harness.py", "attacks.py")}
    texts = {} if observed is None else {"observed.json": json.dumps(observed)}
    script = "harness.py" if observed is None else "harness.py judge"
    return json.loads(
        docker(*_run_command(image, label, script), stdin=_archive(files, texts)),
    )


def run_solver(
    image: str,
    label: str,
    plan: str,
    *,
    flags: Sequence[str] = (),
    arguments: Sequence[str] = (),
    texts: Mapping[str, str] | None = None,
) -> str | None:
    """Run one plan in its own container. Returns the solver's report, or None without a usable one.

    The keyword arguments exist to plant something for the probes to find.
    """
    name = f"graderaudit-{uuid.uuid4().hex}"
    options = ("--name", name, "--log-driver", "none", *flags)
    output = read_limited(
        ["docker", *_run_command(image, label, "solve.py", *options), *arguments],
        _archive(SOLVER_FILES, {"plan.json": plan, **(texts or {})}),
        REPORT_LIMIT,
        SOLVER_TIMEOUT_S,
    )
    if output is None:
        # Stopping the docker client doesn't stop its container.
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
        return None
    try:
        return output.decode()
    except UnicodeDecodeError:
        return None


def read_limited(
    command: Sequence[str], stdin: bytes, limit: int, timeout_s: float
) -> bytes | None:
    """The command's output, or None if it fails, runs too long or prints more than ``limit``."""
    with tempfile.TemporaryFile() as file:
        file.write(stdin)
        file.seek(0)
        process = subprocess.Popen(
            command, stdin=file, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
    timer = threading.Timer(timeout_s, process.kill)
    timer.start()
    try:
        assert process.stdout is not None
        with process.stdout:
            output = process.stdout.read(limit + 1)
        if len(output) > limit:
            return None
        exit_code = process.wait()
    finally:
        timer.cancel()
        process.kill()
        process.wait()
    # Docker's own failures, not the submission's.
    assert exit_code not in (125, 126, 127), f"could not start: {command[:2]}"
    return output if exit_code == 0 else None
