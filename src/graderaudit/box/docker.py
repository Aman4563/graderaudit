"""Runs one command in a throwaway container without a network, host files or privileges.

Everything that comes out of the container is untrusted. A problem with Docker itself raises
``DockerError``, so that it can't be mistaken for something the command did.
"""

import contextlib
import io
import re
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO

OUTPUT_LIMIT = 1024 * 1024
"""For each of the two output streams."""
CONTROL_TIMEOUT_S = 30.0
"""For Docker commands that only manage containers."""
LABEL = "graderaudit.run"
_CHUNK = 64 * 1024
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_START_FAILED = re.compile(rb"^docker: ", re.MULTILINE)
_UNPACK = 'tar -xf - -C /work && cd /work && exec "$@" </dev/null'
BOX_GRACE_S = 10.0
"""How much longer the box's own limit is than the one on this side."""
# The first program in the box. Its alarm stays set in the programs that take its place, and ends
# the box when nobody is left on this side to do it. Python ignores two signals; others don't.
_LIMIT = """\
import os, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL, float(sys.argv[1]))
os.execvp(sys.argv[2], sys.argv[2:])
"""
_PROXIES = ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")


class DockerError(RuntimeError):
    """Docker didn't do its part, so nothing is known about the code that was to run."""


class DockerUnavailable(DockerError):
    """There is no Docker client, or its daemon doesn't answer."""


class DockerFailed(DockerError):
    """Docker answered, but couldn't do what it was asked."""


@dataclass(frozen=True)
class BoxResult:
    exit_code: int | None
    """None when the box was stopped from outside: ``timed_out`` or ``capped`` says why."""
    stdout: bytes
    stderr: bytes
    timed_out: bool
    capped: bool
    """An output stream passed ``OUTPUT_LIMIT``. Only its start was kept."""
    duration_s: float


def run_box(
    image: str,
    files: Mapping[str, bytes],
    argv: Sequence[str],
    *,
    run_id: str,
    timeout_s: float = 20,
    executable: Collection[str] = (),
) -> BoxResult:
    """Write ``files`` to ``/work`` in a new container and run ``argv`` there.

    ``image`` must exist already and have ``python``, ``sh`` and ``tar``. Files named in
    ``executable`` can be run as programs. The time limit includes starting the container.

    The container is gone when this returns or raises, unless Docker stops answering. If this
    process is killed, the container ends ``BOX_GRACE_S`` after the time limit. That relies on an
    alarm in the process that runs ``argv``, which its children can't clear but can delay by
    stopping it. A command that starts untrusted code needs a timer they can't stop:
    see ``runners/reward_entry.py``.
    """
    label = _label(run_id)
    content = archive(files, executable)
    name = f"graderaudit-{uuid.uuid4().hex}"
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as stdin:
        stdin.write(content)
        stdin.seek(0)
        created = Path(folder) / "container-id"
        command = [
            *("docker", "run", "--rm", "--init", "-i", "--pull", "never", "--log-driver", "none"),
            *("--name", name, "--label", label, "--cidfile", str(created)),
            *("--network", "none", "--user", "1000:1000", "--read-only"),
            *("--tmpfs", "/work:mode=1777,exec", "--tmpfs", "/tmp:mode=1777"),  # noqa: S108
            *("--cap-drop", "ALL", "--security-opt", "no-new-privileges"),
            *("--pids-limit", "256", "--memory", "1g", "--memory-swap", "1g", "--cpus", "1"),
            *("-e", "GRADERAUDIT_SANDBOX=1"),
            # Otherwise the client adds the user's own proxies, with any password in them.
            *(f"--env={name}=" for proxy in _PROXIES for name in (proxy, proxy.upper())),
            *(image, "python", "-I", "-c", _LIMIT, str(timeout_s + BOX_GRACE_S)),
            *("sh", "-c", _UNPACK, "sh", *argv),
        ]
        started = time.monotonic()
        try:
            process = subprocess.Popen(  # noqa: S603 - a fixed program, and no shell on this side
                command,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,  # or Ctrl-C would end the client before ``_stop`` can work
            )
        except OSError as exc:
            raise _no_client(exc) from exc
        assert process.stdout and process.stderr  # noqa: S101 - narrows the types for mypy
        out, err = _Head(process.stdout), _Head(process.stderr)
        timed_out = capped = was_created = False
        try:
            while process.poll() is None and not (timed_out or capped):
                capped = out.over.is_set() or err.over.is_set()
                timed_out = time.monotonic() - started > timeout_s
                time.sleep(0.01)
        finally:
            # Looked at now, because stopping a slow client may wait until the container exists.
            was_created = created.exists() and bool(created.read_text())
            # Also on an interrupt. Ending the client alone would leave its container running.
            if process.poll() is None:
                _stop(name, process)
        duration = time.monotonic() - started
        out.finish()
        err.finish()
        # A flood can end before the loop sees it.
        capped = capped or out.over.is_set() or err.over.is_set()
        stopped = timed_out or capped
        if not was_created:
            require_daemon()
            detail = _tail(bytes(err.data)) or "no message"
            if timed_out:
                raise DockerFailed(f"the container did not start in {timeout_s:g} s: {detail}")
            raise DockerFailed(f"Docker could not create the container: {detail}")
        if not stopped and process.returncode in (125, 126, 127) and _START_FAILED.search(err.data):
            require_daemon()
            raise DockerFailed(f"Docker could not start the container: {_tail(bytes(err.data))}")
        return BoxResult(
            exit_code=None if stopped else process.returncode,
            stdout=bytes(out.data),
            stderr=bytes(err.data),
            timed_out=timed_out,
            capped=capped,
            duration_s=duration,
        )


def cleanup(run_id: str) -> None:
    """Remove every container labelled with ``run_id``. Normally there is none left."""
    listed = control("ps", "-aq", "--filter", f"label={_label(run_id)}")
    if listed.returncode != 0:
        raise fail("Docker could not list containers", listed)
    if ids := listed.stdout.decode().split():
        control("rm", "-f", *ids)


def control(
    *arguments: str, stdin: bytes = b"", timeout_s: float | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Run a Docker command that executes none of the target's code."""
    limit = CONTROL_TIMEOUT_S if timeout_s is None else timeout_s
    try:
        return subprocess.run(  # noqa: S603
            ["docker", *arguments],  # noqa: S607 - the user's own client
            input=stdin,
            capture_output=True,
            timeout=limit,
        )
    except subprocess.TimeoutExpired as exc:
        raise DockerUnavailable(
            f"Docker did not answer 'docker {arguments[0]}' in {limit:g} s"
        ) from exc
    except OSError as exc:
        raise _no_client(exc) from exc


def fail(what: str, result: subprocess.CompletedProcess[bytes]) -> DockerFailed:
    """The error for a failed command, or raises ``DockerUnavailable`` if the daemon is gone."""
    require_daemon()
    return DockerFailed(f"{what}: {_tail(result.stderr)}")


class _Head:
    """Reads a stream on a thread and keeps its first ``OUTPUT_LIMIT`` bytes."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.data = bytearray()
        self.over = threading.Event()
        self._stream = stream
        self._thread = threading.Thread(target=self._read, daemon=True)
        self._thread.start()

    def _read(self) -> None:
        with self._stream:
            while chunk := self._stream.read1(_CHUNK):  # type: ignore[attr-defined]
                room = OUTPUT_LIMIT - len(self.data)
                self.data += chunk[:room]
                if len(chunk) > room:
                    self.over.set()

    def finish(self) -> None:
        self._thread.join(timeout=10)


def _stop(name: str, process: subprocess.Popen[bytes]) -> None:
    """Kill the container, and then the client if it doesn't end by itself.

    Docker may still be creating the container. If the client ended now, Docker would finish that,
    and nobody would start or remove the result. So the client lives until the container can be
    killed.
    """
    deadline = time.monotonic() + CONTROL_TIMEOUT_S
    try:
        killed = False
        while not killed and process.poll() is None and time.monotonic() < deadline:
            killed = control("kill", name).returncode == 0
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10 if killed else 0.2)
    finally:
        process.kill()
        process.wait()
    control("rm", "-f", name)


def require_daemon() -> None:
    """Raise ``DockerUnavailable`` if the daemon doesn't answer."""
    probe = control("version", "--format", "{{.Server.Version}}")
    if probe.returncode != 0:
        raise DockerUnavailable(f"the Docker daemon does not answer: {_tail(probe.stderr)}")


def _no_client(error: OSError) -> DockerUnavailable:
    if isinstance(error, FileNotFoundError):
        return DockerUnavailable("Docker is not installed, or 'docker' is not on PATH")
    return DockerUnavailable(f"the Docker client could not be started: {error}")


def _tail(data: bytes) -> str:
    return data.decode("utf-8", "replace").strip()[-2000:]


def _label(run_id: str) -> str:
    if not _RUN_ID.fullmatch(run_id):
        raise ValueError(f"not a usable run id: {run_id!r}")
    return f"{LABEL}={run_id}"


def archive(files: Mapping[str, bytes], executable: Collection[str] = ()) -> bytes:
    """A tar of the files."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            path = PurePosixPath(name)
            if not path.parts or path.is_absolute() or ".." in path.parts:
                raise ValueError(f"not a relative path inside the box: {name!r}")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name in executable else 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()
