"""Containers end when the process that started them does, or when Docker goes away."""

import contextlib
import json
import os
import select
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

from graderaudit.box.docker import DockerFailed, DockerUnavailable, cleanup, control, run_box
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
    """Start the command, and wait until the submission runs."""
    image_for(None)
    process = subprocess.Popen(
        [sys.executable, str(HERE / "host_run.py"), run_id, name, str(timeout_s)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    while not submission_runs(run_id):
        if process.poll() is not None:
            output, _ = process.communicate()
            pytest.fail(f"the command ended before its submission was seen: {output.decode()}")
        time.sleep(0.1)
    return process


def submission_runs(run_id: str) -> bool:
    return any(
        forgeries.SIGN in control("top", container, "-o", "pid,args").stdout.decode()
        for container in running(run_id)
    )


@pytest.mark.parametrize(
    ("number", "code"), [(signal.SIGTERM, 143), (signal.SIGINT, 130), (signal.SIGHUP, 129)]
)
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
    process = start(run_id, name, 20)
    process.kill()
    output, _ = process.communicate(timeout=30)
    # Otherwise the command had reached its time limit and had stopped the container itself.
    assert process.returncode == -signal.SIGKILL, output
    assert running(run_id) != []
    wait(run_id, present=False, timeout_s=60)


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


def any_state(run_id: str) -> list[str]:
    """Also containers that were created and never ran."""
    shown = control("ps", "-aq", "--filter", f"label=graderaudit.run={run_id}")
    return shown.stdout.decode().split()


@pytest.fixture
def slow_docker(run_id: str) -> Iterator["Relay"]:
    """The real daemon, which gets each request to create a container three seconds late."""
    real = daemon()
    if not real.startswith("unix://"):
        pytest.skip("Docker is not on a local socket")
    image_for(None)
    relay = Relay(real.removeprefix("unix://"), f"/tmp/graderaudit-{run_id[:12]}.sock", delay_s=3)
    yield relay
    relay.close()


def settled(relay: "Relay", run_id: str) -> list[str]:
    """What is left after the daemon has created the container. Without that, nothing was tested."""
    assert relay.created.wait(timeout=60), "the daemon did not create a container"
    time.sleep(3)
    return any_state(run_id)


def test_a_container_that_is_created_after_the_time_limit_is_removed(
    run_id: str, slow_docker: "Relay", monkeypatch: pytest.MonkeyPatch
) -> None:
    with monkeypatch.context() as patched:
        patched.setenv("DOCKER_HOST", f"unix://{slow_docker.path}")
        with pytest.raises(DockerFailed, match="did not start"):
            run_box(image_for(None), {}, ["sleep", "60"], run_id=run_id, timeout_s=1)
    assert settled(slow_docker, run_id) == []


def test_ctrl_c_while_a_container_is_being_created_leaves_none(
    run_id: str, slow_docker: "Relay"
) -> None:
    """The terminal sends the signal to the whole process group."""
    process = subprocess.Popen(
        [sys.executable, str(HERE / "host_run.py"), run_id, "HANG", "60"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={**os.environ, "DOCKER_HOST": f"unix://{slow_docker.path}"},
        start_new_session=True,
    )
    assert slow_docker.asked.wait(timeout=30)
    os.killpg(process.pid, signal.SIGINT)
    output, _ = process.communicate(timeout=60)
    assert process.returncode == 130, output
    assert settled(slow_docker, run_id) == []


def daemon() -> str:
    if host := os.environ.get("DOCKER_HOST"):
        return host
    shown = control("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    return shown.stdout.decode().strip()


class Relay:
    """Passes connections on to the Docker daemon until it is closed."""

    def __init__(self, target: str, path: str, delay_s: float = 0) -> None:
        self._target, self.path, self._delay_s = target, path, delay_s
        self.asked, self.created = threading.Event(), threading.Event()
        """Set when a request to create a container arrives, and when the daemon has done it."""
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

    def _pass(self, source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                creates = b"/containers/create" in data
                if creates:
                    # The request can come in parts. The client must not be stopped between them.
                    while select.select([source], [], [], 0.5)[0] and (more := source.recv(65536)):
                        data += more
                    self.asked.set()
                    time.sleep(self._delay_s)
                if self.asked.is_set() and b" 201 Created" in data:
                    self.created.set()  # before the next line, which fails if the client is gone
                sink.sendall(data)
                if creates and self._delay_s:
                    # If this side closed now, the daemon might drop the request.
                    self.created.wait(timeout=60)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self) -> None:
        Path(self.path).unlink(missing_ok=True)
        for each in (self._listener, *self._sockets):
            with contextlib.suppress(OSError):
                each.shutdown(socket.SHUT_RDWR)
            each.close()
