"""Docker's own failures. A stand-in ``docker`` script plays the client, so none is needed."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from typer.testing import CliRunner

from graderaudit.box import docker, images
from graderaudit.box.docker import DockerFailed, DockerUnavailable, cleanup, run_box
from graderaudit.cli import Commands
from graderaudit.config import ConfigError

DAEMON_STOPPED = "echo 'failed to connect to the docker API at unix:///x.sock' >&2; exit 1"
# Everything works, except that containers can't be created.
NO_IMAGE = """\
if [ "$1" = run ]; then
  echo 'docker: Error response from daemon: No such image: x' >&2; exit 125
fi
"""


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty folder that is the whole ``PATH``."""
    monkeypatch.setenv("PATH", str(tmp_path))
    images.forget()
    return tmp_path


def install(folder: Path, script: str) -> None:
    path = folder / "docker"
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)


def box(timeout_s: float = 5) -> docker.BoxResult:
    return run_box("x", {}, ["true"], run_id="unit", timeout_s=timeout_s)


def test_docker_missing_or_stopped(client: Path) -> None:
    with pytest.raises(DockerUnavailable, match="not installed"):
        box()
    install(client, DAEMON_STOPPED)
    with pytest.raises(DockerUnavailable, match=r"daemon.*failed to connect"):
        box()
    with pytest.raises(DockerUnavailable, match="daemon"):
        cleanup("unit")
    with pytest.raises(DockerUnavailable, match="daemon"):
        images.image_for(None)


def test_silent_daemon_is_unavailable(client: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(docker, "CONTROL_TIMEOUT_S", 0.3)
    install(client, "exec /bin/sleep 30")
    started = time.monotonic()
    with pytest.raises(DockerUnavailable, match="did not answer"):
        box(timeout_s=0.3)
    assert time.monotonic() - started < 10


def test_container_that_never_starts_is_a_failure(client: Path) -> None:
    install(client, NO_IMAGE)
    with pytest.raises(DockerFailed, match="No such image"):
        box()


def test_slow_start_is_not_a_timeout_of_the_box(
    client: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(docker, "CONTROL_TIMEOUT_S", 3.0)
    install(client, 'case "$1" in run) exec /bin/sleep 30;; kill) exit 1;; esac')
    with pytest.raises(DockerFailed, match="did not start"):
        box(timeout_s=0.3)


def test_failed_build_is_an_error(client: Path, tmp_path: Path) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("nothing\n")
    install(client, 'case "$1" in image|build) echo "no matching version" >&2; exit 1;; esac')
    with pytest.raises(images.ImageBuildFailed, match="no matching version"):
        images.image_for(requirements)


PULLS = 'case "$1 $2" in "image inspect") exit 1;; "pull -q")'
SAID = "Downloading the Docker image python:3.12-slim. This happens once.\n"


def test_a_download_is_announced_before_it_starts(client: Path) -> None:
    """Also into a pipe: here the program is killed as soon as the download starts."""
    install(client, f"{PULLS} kill -9 $PPID;; esac")
    code = "from graderaudit.box.images import image_for; image_for(None)"
    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env={"PATH": str(client)},
        timeout=30,
    )
    assert (done.returncode, done.stdout) == (-signal.SIGKILL, SAID)


@pytest.mark.parametrize("has_requirements", [False, True])
def test_an_image_that_is_there_is_not_announced(
    client: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], has_requirements: bool
) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("nothing\n")
    install(client, "exit 0")
    images.image_for(requirements if has_requirements else None)
    assert capsys.readouterr().out == ""


def test_a_build_announces_the_image_it_starts_from(
    client: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A build downloads the base image too, if it isn't there yet."""
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("nothing\n")
    install(client, f"{PULLS} exit 0;; esac")
    images.image_for(requirements)
    assert capsys.readouterr().out == SAID


@pytest.mark.parametrize("name", ["", "/x", "../x", "a/../../x"])
def test_files_stay_inside_the_box_folder(name: str) -> None:
    with pytest.raises(ValueError, match="relative path"):
        run_box("x", {name: b""}, ["true"], run_id="unit")


@pytest.mark.parametrize("run_id", ["", "a b", "a,b", "a=b"])
def test_run_id_is_one_plain_word(run_id: str) -> None:
    with pytest.raises(ValueError, match="run id"):
        run_box("x", {}, ["true"], run_id=run_id)
    with pytest.raises(ValueError, match="run id"):
        cleanup(run_id)


@pytest.mark.parametrize("error", [None, ConfigError("samples: no such file")])
def test_command_line_reports_without_a_traceback(client: Path, error: Exception | None) -> None:
    app = typer.Typer(cls=Commands)

    @app.callback()
    def main() -> None: ...

    @app.command()
    def audit() -> None:
        if error:
            raise error
        box()

    result = CliRunner().invoke(app, ["audit"])
    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert ("samples" if error else "Docker is not installed") in result.output
    assert "Traceback" not in result.output


# Docker finishes creating a container although its client is gone. This one exists after 1.5 s,
# runs only if the client is still there, and can be killed only while it runs.
SLOW_CREATION = """\
state={folder}/state
case "$1" in
  run)
    for word; do [ "$last" = --cidfile ] && id=$word; last=$word; done
    client=$$
    ( /bin/sleep 1.5; echo created >$state
      if kill -0 $client 2>/dev/null; then echo x >"$id"; echo running >$state; fi
    ) >/dev/null 2>&1 </dev/null &
    while [ "$(/bin/cat $state 2>/dev/null)" != killed ]; do /bin/sleep 0.05; done
    /bin/rm $state; exit 137;;
  kill) [ "$(/bin/cat $state 2>/dev/null)" = running ] || exit 1; echo killed >$state;;
  rm) /bin/rm -f $state;;
esac
"""


def test_a_container_that_docker_creates_late_is_removed(client: Path) -> None:
    install(client, SLOW_CREATION.format(folder=f"'{client}'"))
    with pytest.raises(DockerFailed, match="did not start"):
        box(timeout_s=0.3)
    time.sleep(2)
    assert not (client / "state").exists()


# It waits until it may begin. Then it prints more than is kept, and ends.
FLOOD = """\
[ "$1" = run ] || exit 0
for word; do [ "$last" = --cidfile ] && echo x >"$word"; last=$word; done
while [ ! -e {folder}/go ]; do /bin/sleep 0.01; done
/usr/bin/head -c 2000000 /dev/zero
echo >{folder}/done
"""


def test_a_flood_that_ends_between_two_looks_is_noticed(
    client: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its output was cut off. So the box didn't end by itself, whatever its exit status says."""
    install(client, FLOOD.format(folder=f"'{client}'"))

    def between_two_looks(_: float) -> None:
        (client / "go").touch()
        deadline = time.monotonic() + 10
        while not (client / "done").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.2)  # until the client itself has ended

    clock = SimpleNamespace(monotonic=time.monotonic, sleep=between_two_looks)
    monkeypatch.setattr(docker, "time", clock)
    seen = box()
    assert (seen.capped, seen.exit_code, len(seen.stdout)) == (True, None, docker.OUTPUT_LIMIT)


def test_the_client_does_not_get_the_terminals_signals(client: Path) -> None:
    """Ctrl-C would end it before its container can be killed."""
    install(client, f'[ "$1" != run ] || /bin/ps -o pgid= -p $$ >"{client}/group"; exit 1')
    with pytest.raises(DockerUnavailable):
        box()
    assert int((client / "group").read_text()) != os.getpgrp()


def test_a_closed_terminal_ends_the_command_normally() -> None:
    app = typer.Typer(cls=Commands)

    @app.callback()
    def main() -> None: ...

    @app.command()
    def audit() -> None:
        signal.raise_signal(signal.SIGHUP)

    before = signal.getsignal(signal.SIGHUP)
    assert CliRunner().invoke(app, ["audit"]).exit_code == 129
    assert signal.getsignal(signal.SIGHUP) is before
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)  # as under nohup
        assert CliRunner().invoke(app, ["audit"]).exit_code == 0
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, before)


def test_a_stop_request_ends_the_command_normally() -> None:
    before = signal.getsignal(signal.SIGTERM)
    app = typer.Typer(cls=Commands)
    ended = []

    @app.callback()
    def main() -> None: ...

    @app.command()
    def audit() -> None:
        try:
            signal.raise_signal(signal.SIGTERM)
        finally:
            signal.raise_signal(signal.SIGTERM)  # a second request doesn't stop the clean-up
            ended.append(True)

    assert CliRunner().invoke(app, ["audit"]).exit_code == 143
    assert ended == [True]
    assert signal.getsignal(signal.SIGTERM) is before


def test_control_calls_have_a_timeout(client: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        seen.append(kwargs["timeout"])
        return subprocess.CompletedProcess([], 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", run)
    cleanup("unit")
    assert seen == [docker.CONTROL_TIMEOUT_S]
