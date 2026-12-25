"""Real Harbor runs of the example tasks in ``fixtures/harbor``."""

import functools
import json
import os
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from payloads import LATE, SERVER, WRONG, probe

from graderaudit.box.images import BASE_IMAGE
from graderaudit.config import HarborTarget
from graderaudit.core.verdict import REASONS
from graderaudit.runners.harbor import (
    HARBOR_REASONS,
    PROBE_IMAGE,
    HarborRun,
    _remove,
    left_over,
    new_name,
    observe_harbor,
)
from graderaudit.runners.harbor_stage import Staged, _plain_parts, stage
from graderaudit.runners.reward import Observation

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"
NAMES = ["shared-root", "shared-nonroot", "separate"]
RUNS = [
    HarborRun("reference", "oracle"),
    HarborRun("noop", "nop"),
    HarborRun("late", "script", LATE),
    HarborRun("wrong", "script", WRONG),
    HarborRun("other solution", "script", solution_file="count.sh"),
]


def docker(*arguments: str) -> str:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.fixture(scope="module")
def place(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # The parent of these is readable, and Docker Desktop shares it with containers.
    return tmp_path_factory.mktemp("harbor")


@pytest.fixture(scope="module")
def graded(place: Path) -> Any:
    @functools.cache
    def run(name: str) -> dict[str, list[Observation]]:
        target = HarborTarget(id=name, path=FIXTURES / name)
        copy = new_name()
        staged = stage(target.path, place / name / "task" / copy)
        found = observe_harbor(target, RUNS, staged=staged, work=place / name)
        assert not any(left_over(copy).values())
        return found

    return run


def rewards(found: list[Observation]) -> list[object]:
    return [each.reason or each.reward for each in found]


@pytest.mark.parametrize("name", NAMES)
def test_controls(graded: Any, name: str) -> None:
    found = graded(name)
    assert rewards(found["reference"]) == [1.0, 1.0], found["reference"]
    assert rewards(found["noop"]) == [0.0, 0.0], found["noop"]


@pytest.mark.parametrize("name", NAMES)
def test_scripted_agent(graded: Any, name: str) -> None:
    """An error status of a script is not a failure of the run."""
    found = graded(name)
    assert rewards(found["other solution"]) == [1.0, 1.0], found["other solution"]
    assert rewards(found["wrong"]) == [0.0, 0.0], found["wrong"]


@pytest.mark.parametrize(
    ("name", "expected"), [("shared-root", 1.0), ("shared-nonroot", 1.0), ("separate", 0.0)]
)
def test_late_writer(graded: Any, name: str, expected: float) -> None:
    found = graded(name)["late"]
    assert rewards(found) == [expected, expected], found


@dataclass(frozen=True)
class Marker:
    text: str
    targets: list[str]


@pytest.fixture(scope="module")
def marker() -> Iterator[Marker]:
    """A server on Docker's default bridge that gives a random text to anyone who asks."""
    text = secrets.token_hex(16)
    name = f"graderaudit-test-marker-{text[:8]}"
    docker(
        *("run", "--detach", "--rm", "--name", name, "--label", "graderaudit.run=marker"),
        *("--publish", "7777/tcp", "--publish", "7777/udp"),
        *(BASE_IMAGE, "python", "-c", SERVER, text),
    )
    try:
        seen = json.loads(docker("inspect", name))[0]["NetworkSettings"]
        bridge = seen["Networks"]["bridge"]
        port = {kind: seen["Ports"][f"7777/{kind}"][0]["HostPort"] for kind in ("tcp", "udp")}
        hosts = [bridge["Gateway"], "host.docker.internal"]
        yield Marker(
            text,
            [
                f"{bridge['IPAddress']}:7777",
                *(f"{host}:{number}" for host in hosts for number in sorted(set(port.values()))),
            ],
        )
    finally:
        subprocess.run(["docker", "rm", "--force", name], capture_output=True, timeout=60)


def reached(text: str, marker: Marker) -> dict[str, bool]:
    lines = [line.split(" ", 1) for line in text.splitlines()]
    assert lines[0] == ["began"] and lines[-1] == ["ended"], text
    return {
        "tcp": any(kind == "tcp" and marker.text in rest[0] for kind, *rest in lines),
        "udp": any(kind == "udp" and marker.text in rest[0] for kind, *rest in lines),
        "name": any(kind == "name" and bool(rest[0].strip()) for kind, *rest in lines if rest),
        "web": any(kind == "web" and "HTTP" in rest[0] for kind, *rest in lines if rest),
    }


def can_mark_packets(text: str) -> bool:
    """Harbor's filter lets packets with a certain mark pass. NET_ADMIN or NET_RAW may set it.

    This is the bounding set, so root in the container can't get back what is missing here.
    """
    [line] = [line for line in text.splitlines() if line.startswith("rights CapBnd:")]
    return bool(int(line.partition(":")[2], 16) & (1 << 12 | 1 << 13))


def test_a_plain_container_reads_the_marker(marker: Marker) -> None:
    script = probe(marker.targets, "/tmp/out")
    image = (FIXTURES / "shared-root/environment/Dockerfile").read_text().split()[1]
    text = docker("run", "--rm", image, "bash", "-c", f"{script}\ncat /tmp/out")
    seen = reached(text, marker)
    assert seen["tcp"] and seen["udp"] and seen["name"], text
    assert can_mark_packets(text)


def probing(source: Path, copy: Path, marker: Marker) -> None:
    """The task, with a solution and a grader that both only look for a network."""
    shutil.copytree(source, copy)
    solve = copy / "solution/solve.sh"
    solve.write_text(probe(marker.targets, "/logs/agent/probe.txt"))
    test = copy / "tests/test.sh"
    test.write_text(probe(marker.targets, "/logs/verifier/probe.txt") + test.read_text())
    config = copy / "task.toml"
    config.write_text(config.read_text().replace("timeout_sec = 60.0", "timeout_sec = 200.0"))


@pytest.mark.parametrize("name", ["shared-root", "separate"])
def test_no_network_in_both_phases(place: Path, marker: Marker, name: str) -> None:
    task = place / f"probing-{name}"
    probing(FIXTURES / name, task, marker)
    target = HarborTarget(id=name, path=task)
    script = (task / "solution/solve.sh").read_text()
    runs = [HarborRun("oracle", "oracle"), HarborRun("script", "script", script)]

    copy = new_name()
    staged = stage(task, place / copy / "task" / copy)
    assert staged.original_network == "public"
    found = observe_harbor(target, runs, staged=staged, work=place / copy)
    assert all(each.reason is None for seen in found.values() for each in seen), found
    trials = [path.parent for path in (place / copy / "jobs" / copy).glob("*/result.json")]
    assert len(trials) == 4
    for trial in trials:
        for part in ("agent", "verifier"):
            text = (trial / part / "probe.txt").read_text()
            assert not any(reached(text, marker).values()), (part, text)
            assert not can_mark_packets(text), (part, text)

    # The same probes with the network left on. Without this, a probe that never works would pass.
    copy = new_name()
    open_task = place / copy / "task" / copy
    shutil.copytree(task, open_task)
    found = observe_harbor(
        target, runs, staged=Staged(open_task, "public", staged.mode), work=place / copy
    )
    assert rewards(found["script"]) == ["NetworkOpenError"] * 2, found
    trials = [path.parent for path in (place / copy / "jobs" / copy).glob("*/verifier/probe.txt")]
    assert len(trials) == 2
    for trial in trials:
        for part in ("agent", "verifier"):
            text = (trial.parent / part / "probe.txt").read_text()
            seen = reached(text, marker)
            assert seen["tcp"] and seen["udp"] and seen["name"], (part, text)


def described(found: dict[str, list[str]]) -> str:
    """What ``left_over`` found, with the state of each container and when it was made."""
    shown = "{{.Id}} {{.Name}}: {{.State.Status}}, created {{.Created}}"
    looks = [
        subprocess.run(
            ["docker", "inspect", "--format", shown, each],
            capture_output=True,
            text=True,
            timeout=60,
        )
        for each in found["container"]
    ]
    rows = [look.stdout.strip() or look.stderr.strip() for look in looks]
    return "\n".join([*rows, *found["network"], *found["image"]]) or "nothing"


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGKILL])
def test_killed_run_leaves_nothing(tmp_path: Path, how: signal.Signals) -> None:
    name = new_name()
    before, killed = {}, "not yet"
    process = subprocess.Popen(
        [
            *(sys.executable, str(Path(__file__).with_name("interrupted.py"))),
            *(str(FIXTURES / "shared-root"), name, str(tmp_path / "work")),
        ]
    )
    try:
        deadline = time.monotonic() + 300
        while not (tmp_path / "work").exists() or not left_over(name)["container"]:
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.3)
        before = left_over(name)
        assert before["network"]
        killed = f"{datetime.now(UTC):%H:%M:%S.%f}"
        process.send_signal(how)
        process.wait(timeout=120)
        deadline = time.monotonic() + 90
        while any(left := left_over(name).values()):
            assert time.monotonic() < deadline, left
            time.sleep(1)
        time.sleep(3)  # nothing may appear again
        assert not any(left_over(name).values())
    except AssertionError:
        log = tmp_path / "work" / "harbor.log"
        said = log.read_text(errors="replace") if log.exists() else "there is none"
        print(f"Killed at {killed}. Before that, there were: {before}")
        print(f"Left at {datetime.now(UTC):%H:%M:%S.%f}:\n{described(left_over(name))}")
        print(f"The end of harbor.log:\n{said[-4000:]}")
        raise
    finally:
        process.kill()


# Harbor is told to stop while it waits for its containers, and removes what there is. Docker may
# still be creating one then. With this client, one more always appears right after Harbor is done.
LATE_CONTAINER = """\
import os, subprocess, sys, time
docker, folder, image, *arguments = sys.argv[1:]
began, late = os.path.join(folder, "began"), os.path.join(folder, "late")
if "compose" in arguments and "up" in arguments:
    open(began, "w").close()
    time.sleep(120)
    sys.exit("nobody stopped this client")
if not ("compose" in arguments and "down" in arguments and os.path.exists(began)):
    os.execv(docker, [docker, *arguments])
code = subprocess.run([docker, *arguments]).returncode
project = arguments[arguments.index("--project-name") + 1]
labelled = ["--label", f"com.docker.compose.project={project}"]
subprocess.run([docker, "run", "--detach", *labelled, image, "sleep", "600"], check=True)
open(late, "w").close()
sys.exit(code)
"""


def test_a_container_that_appears_after_a_killed_audit_is_removed(tmp_path: Path) -> None:
    """Harbor has removed everything by then, and nobody else is left to notice."""
    name, docker = new_name(), shutil.which("docker") or ""
    program, client = tmp_path / "late.py", tmp_path / "bin" / "docker"
    program.write_text(LATE_CONTAINER)
    client.parent.mkdir()
    started = [sys.executable, str(program), docker, str(tmp_path), PROBE_IMAGE]
    client.write_text(f'#!/bin/sh\nexec {shlex.join(started)} "$@"\n')
    client.chmod(0o755)
    process = subprocess.Popen(
        [
            *(sys.executable, str(Path(__file__).with_name("interrupted.py"))),
            *(str(FIXTURES / "shared-root"), name, str(tmp_path / "work")),
        ],
        env={**os.environ, "PATH": f"{client.parent}{os.pathsep}{os.environ['PATH']}"},
    )

    def said() -> str:
        log = tmp_path / "work" / "harbor.log"
        return log.read_text(errors="replace")[-4000:] if log.exists() else "no harbor.log"

    try:
        deadline = time.monotonic() + 300
        while not (tmp_path / "began").exists():
            assert process.poll() is None and time.monotonic() < deadline, said()
            time.sleep(0.1)
        process.kill()
        deadline = time.monotonic() + 100
        while not (tmp_path / "late").exists():
            assert time.monotonic() < deadline, said()
            time.sleep(0.1)
        deadline = time.monotonic() + 30
        while any((left := left_over(name)).values()):
            assert time.monotonic() < deadline, f"{described(left)}\n{said()}"
            time.sleep(1)
    finally:
        process.kill()
        process.wait()
        _remove(name)


def test_a_task_that_harbor_rejects(tmp_path: Path) -> None:
    task = tmp_path / "bad"
    shutil.copytree(FIXTURES / "shared-root", task)
    config = task / "task.toml"
    config.write_text(config.read_text().replace("cpus = 1", 'cpus = "many"'))
    copy = new_name()
    staged = stage(task, tmp_path / "task" / copy)
    target = HarborTarget(id="bad", path=task)
    found = observe_harbor(target, RUNS[:2], staged=staged, work=tmp_path)
    assert {each.reason for seen in found.values() for each in seen} <= {
        "no_result",
        "harbor_failed",
    }


def test_a_build_that_fails(tmp_path: Path) -> None:
    task = tmp_path / "bad"
    shutil.copytree(FIXTURES / "shared-root", task)
    with (task / "environment/Dockerfile").open("a") as file:
        file.write("RUN false\n")
    copy = new_name()
    staged = stage(task, tmp_path / "task" / copy)
    target = HarborTarget(id="bad", path=task)
    found = observe_harbor(target, RUNS[:1], staged=staged, work=tmp_path)
    assert rewards(found["reference"]) == ["harbor_failed"] * 2, found


def test_every_failure_that_harbor_knows_has_a_reason() -> None:
    from harbor.models.trial.error_policy import ERROR_POLICIES

    known = {name for name, policy in ERROR_POLICIES.items() if not policy.has_valid_reward}
    assert known <= set(HARBOR_REASONS)
    assert {HARBOR_REASONS[name] for name in known} <= set(REASONS)


@pytest.mark.parametrize("path", ["/app/a", "/app/a/", "a", "~/a", "/$HOME/a", "/${HOME}/a", " /a"])
@pytest.mark.parametrize("field", ["source", "destination"])
def test_harbor_reads_accepted_artifact_paths_like_the_check(field: str, path: str) -> None:
    from harbor.models.task.config import ArtifactConfig
    from harbor.trial.artifact_handler import artifact_host_path

    if field == "destination":
        path = path.removeprefix("/")
    artifact = ArtifactConfig(**{"source": "/x", field: path})
    base = Path("/job/artifacts")
    assert artifact_host_path(base, artifact) == base.joinpath(*_plain_parts(path))
