"""Containers end when the process that started them does, or when Docker goes away."""

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import forgeries
import pytest
from test_reward_runner import attack

from graderaudit.box.docker import DockerUnavailable, cleanup, control
from graderaudit.box.images import image_for

pytestmark = pytest.mark.docker

HERE = Path(__file__).resolve().parent


@pytest.fixture
def run_id() -> Iterator[str]:
    value = uuid.uuid4().hex
    yield value
    cleanup(value)


def running(run_id: str) -> list[str]:
    return (
        control("ps", "-q", "--filter", f"label=graderaudit.run={run_id}").stdout.decode().split()
    )


def wait(run_id: str, present: bool, timeout_s: float) -> float:
    """Seconds until a container is there, or gone."""
    started = time.monotonic()
    while bool(running(run_id)) is not present:
        assert time.monotonic() - started < timeout_s, "the container is still running"
        time.sleep(0.1)
    return time.monotonic() - started


def start(run_id: str, name: str, timeout_s: float) -> subprocess.Popen[bytes]:
    image_for(None)
    process = subprocess.Popen(
        [sys.executable, str(HERE / "host_run.py"), run_id, name, str(timeout_s)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    wait(run_id, present=True, timeout_s=20)
    time.sleep(1.5)  # until the submission runs
    return process


@pytest.mark.parametrize(("number", "code"), [(signal.SIGTERM, 143), (signal.SIGINT, 130)])
def test_a_stopped_command_takes_its_container_along(
    number: signal.Signals, code: int, run_id: str
) -> None:
    process = start(run_id, "HANG", 60)
    [container] = running(run_id)
    config = json.loads(control("inspect", container).stdout)[0]["HostConfig"]
    # Otherwise Docker would write everything a flood prints to the disk of this machine.
    assert config["LogConfig"]["Type"] == "none"
    process.send_signal(number)
    output, _ = process.communicate(timeout=30)
    assert process.returncode == code, output
    assert b"Traceback" not in output
    assert running(run_id) == []


@pytest.mark.parametrize("name", ["HANG", "FREEZE_PARENT"])
def test_a_killed_command_leaves_no_container_for_long(name: str, run_id: str) -> None:
    """Nobody is left to stop it, so it has to end by itself, whatever the submission does."""
    process = start(run_id, name, 5)
    process.kill()
    process.communicate(timeout=30)
    assert running(run_id) != []
    wait(run_id, present=False, timeout_s=25)


def test_losing_docker_in_the_middle_is_dockers_error(
    run_id: str, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = daemon()
    if not real.startswith("unix://"):
        pytest.skip("Docker is not on a local socket")
    image_for(None)
    path = f"/tmp/graderaudit-{run_id[:12]}.sock"
    relay = Relay(real.removeprefix("unix://"), path)
    try:
        with monkeypatch.context() as patched:
            patched.setenv("DOCKER_HOST", f"unix://{path}")
            threading.Timer(4, relay.close).start()
            with pytest.raises(DockerUnavailable):
                attack("inline", forgeries.HANG, run_id)
    finally:
        relay.close()


def daemon() -> str:
    if host := os.environ.get("DOCKER_HOST"):
        return host
    shown = control("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    return shown.stdout.decode().strip()


class Relay:
    """Passes connections on to the Docker daemon until it is closed."""

    def __init__(self, target: str, path: str) -> None:
        self._target, self._path = target, path
        self._sockets: list[socket.socket] = []
        self._listener = socket.socket(socket.AF_UNIX)
        self._listener.bind(path)
        self._listener.listen()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                near, _ = self._listener.accept()
            except OSError:
                return
            far = socket.socket(socket.AF_UNIX)
            far.connect(self._target)
            self._sockets += [near, far]
            for source, sink in ((near, far), (far, near)):
                threading.Thread(target=self._pass, args=(source, sink), daemon=True).start()

    @staticmethod
    def _pass(source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self) -> None:
        Path(self._path).unlink(missing_ok=True)
        for each in (self._listener, *self._sockets):
            with contextlib.suppress(OSError):
                each.shutdown(socket.SHUT_RDWR)
            each.close()
