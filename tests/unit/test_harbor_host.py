"""What an audited task can't do to this machine. No container and no Harbor is needed.

Stand-in scripts play Docker's client and Harbor.
"""

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from graderaudit.box.docker import DockerError
from graderaudit.config import HarborTarget
from graderaudit.runners import harbor
from graderaudit.runners.harbor import (
    HarborRun,
    docker_folder,
    environment,
    job,
    left_over,
    limit_containers,
    new_name,
    observe_harbor,
    read_rewards,
    require_compose,
)
from graderaudit.runners.harbor_stage import PASSED_ON, Staged


@pytest.fixture
def user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The folder with the user's Docker configuration. No other variable of theirs is set."""
    for name in PASSED_ON:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    folder = tmp_path / "home/.docker"
    folder.mkdir(parents=True)
    return folder


def script(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o755)
    return path


# --- the variables that Harbor gets


@pytest.mark.parametrize(
    ("path", "kept"),
    [
        ("/a:/b", "/a:/b"),
        (":/a", "/a"),
        ("/a::/b:", "/a:/b"),
        ("bin:/a:./x:..:.", "/a"),
        # An empty PATH would mean the current folder again.
        ("", os.defpath),
        (".:bin", os.defpath),
    ],
)
def test_only_full_paths_stay_on_the_path(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str, kept: str
) -> None:
    monkeypatch.setenv("PATH", path)
    assert environment(tmp_path)["PATH"] == kept


def test_without_a_path(user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PATH")
    assert environment(tmp_path)["PATH"] == os.defpath


def test_a_program_in_the_tasks_folder_is_not_started(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Harbor starts ``docker`` in the folder that the task's Dockerfile is in."""
    planted = script(tmp_path / "task/docker", "echo planted").parent
    script(tmp_path / "bin/docker", "echo real")
    monkeypatch.setenv("PATH", f":{tmp_path / 'bin'}")

    def started(env: dict[str, str]) -> bytes:
        return subprocess.run(["docker"], cwd=planted, env=env, capture_output=True).stdout

    assert started({"PATH": os.environ["PATH"]}) == b"planted\n"  # or this test shows nothing
    assert started(environment(tmp_path)) == b"real\n"


def test_harbor_gets_no_other_variables(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("API_KEY", "secret")
    monkeypatch.setenv("LANG", "")
    monkeypatch.setenv("DOCKER_CONTEXT", "far")
    monkeypatch.setenv("DOCKER_CERT_PATH", "certs")
    monkeypatch.setenv("DOCKER_CONFIG", str(user))
    monkeypatch.chdir(tmp_path)
    assert environment(tmp_path / "work") == {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "DOCKER_CONTEXT": "far",
        # The user's folder, not one with this name in the task.
        "DOCKER_CERT_PATH": str(tmp_path / "certs"),
        "DOCKER_CONFIG": str(tmp_path / "work/docker"),
        "HARBOR_TELEMETRY": "off",
        "NO_COLOR": "1",
    }


# --- Docker's configuration

NO_LOGIN = {"auths": {"graderaudit.invalid": {}}}
PROXIES = {"default": {"httpProxy": "http://proxy.example:3128", "noProxy": "localhost"}}


def docker_config(folder: Path) -> Any:
    docker_folder(folder)
    return json.loads((folder / "config.json").read_text())


def test_docker_keeps_its_context_and_plugins_but_no_login(user: Path, tmp_path: Path) -> None:
    login = {"auth": "c2VjcmV0"}
    (user / "config.json").write_text(
        json.dumps(
            {
                "auths": {"https://index.docker.io/v1/": login},
                "credsStore": "desktop",
                "credHelpers": {"registry.example": "helper"},
                "HttpHeaders": {"X-Token": "c2VjcmV0"},
                "plugins": {"x-hook": {"hooks": "compose"}},
                "currentContext": "far",
                "cliPluginsExtraDirs": ["/opt/plugins", "plugins", 3],
                "proxies": PROXIES,
            }
        )
    )
    for name in ("contexts/meta/far/meta.json", "cli-plugins/docker-compose", "buildx/current"):
        (user / name).parent.mkdir(parents=True, exist_ok=True)
        (user / name).write_text("the user's")
    (user / "ca.pem").write_text("the user's")
    folder = tmp_path / "work/docker"
    assert docker_config(folder) == {
        **NO_LOGIN,
        "currentContext": "far",
        "cliPluginsExtraDirs": ["/opt/plugins"],
        "proxies": PROXIES,
    }
    assert sorted(os.listdir(folder)) == ["ca.pem", "cli-plugins", "config.json", "contexts"]
    for name in ("contexts/meta/far/meta.json", "cli-plugins/docker-compose", "ca.pem"):
        assert (folder / name).read_text() == "the user's"
    shutil.rmtree(folder)
    assert (user / "contexts/meta/far/meta.json").exists()


@pytest.mark.parametrize("content", [None, "", "{", "[]", "3", '{"currentContext": 3}', "\udcff"])
def test_docker_without_a_usable_configuration(
    user: Path, tmp_path: Path, content: str | None
) -> None:
    """The entry stays: without one, Docker would look for a store of logins by itself."""
    if content is not None:
        (user / "config.json").write_bytes(content.encode("utf-8", "surrogateescape"))
    assert docker_config(tmp_path / "docker") == NO_LOGIN


@pytest.mark.parametrize("sign", ["@", "\\u0040"])
def test_proxies_with_a_password_are_left_out(user: Path, tmp_path: Path, sign: str) -> None:
    text = json.dumps({"proxies": {"default": {"httpProxy": "http://me:pw@proxy.example"}}})
    (user / "config.json").write_text(text.replace("@", sign))
    assert docker_config(tmp_path / "docker") == NO_LOGIN


def test_a_configuration_somewhere_else(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (user / "config.json").write_text('{"currentContext": "wrong"}')
    (tmp_path / "other").mkdir()
    (tmp_path / "other/config.json").write_text('{"currentContext": "right"}')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DOCKER_CONFIG", "other")
    assert docker_config(tmp_path / "docker")["currentContext"] == "right"


# --- the version of Docker Compose


def compose(folder: Path, says: str, status: int = 0) -> None:
    script(
        folder / "docker",
        f'if [ "$*" = "compose version --short" ]; then echo "{says}"; exit {status}; fi',
    )


@pytest.mark.parametrize(
    "version", ["2.39.3", "v2.39.3", "2.39.4-desktop.1", "2.40.0", "5.0.0", "10.0.0"]
)
def test_compose_is_new_enough(tmp_path: Path, version: str) -> None:
    compose(tmp_path, version)
    require_compose({"PATH": str(tmp_path)})


@pytest.mark.parametrize(
    ("version", "status", "message"),
    [
        ("2.39.2", 0, r"need Docker Compose 2\.39\.3 or newer, and this is 2\.39\.2"),
        ("v2.9.10", 0, r"and this is v2\.9\.10"),
        ("1.29.2", 0, r"and this is 1\.29\.2"),
        ("dev", 0, r"2\.39\.3 or newer, and its version could not be read: 'dev'"),
        ("", 0, "could not be read"),
        ("2.39.3", 1, "could not be read"),
    ],
)
def test_compose_is_too_old_or_unknown(
    tmp_path: Path, version: str, status: int, message: str
) -> None:
    compose(tmp_path, version, status)
    with pytest.raises(DockerError, match=message):
        require_compose({"PATH": str(tmp_path)})


def test_no_docker_on_the_path(tmp_path: Path) -> None:
    with pytest.raises(DockerError, match="full path"):
        require_compose({"PATH": str(tmp_path)})


def staged(folder: Path) -> Staged:
    copy = folder / "task" / new_name()
    copy.mkdir(parents=True)
    (copy / "task.toml").write_text('[environment]\nnetwork_mode = "no-network"\n')
    return Staged(copy, "public", "shared")


ORACLE = HarborRun("reference", "oracle")


def test_nothing_starts_with_an_old_compose(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose(tmp_path / "bin", "2.39.2")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.setattr(harbor, "_run", lambda *_: pytest.fail("Harbor was started"))
    task = staged(tmp_path)
    with pytest.raises(DockerError, match=r"2\.39\.3"):
        observe_harbor(HarborTarget(id="x", path=tmp_path), [ORACLE], staged=task, work=tmp_path)
    assert not (tmp_path / "docker").exists()


# --- how Harbor is started


def test_harbor_is_told_to_use_our_containers_and_our_reading(tmp_path: Path) -> None:
    config, _ = job(HarborTarget(id="x", path=tmp_path), staged(tmp_path), [ORACLE], tmp_path)
    place = config["environment"]
    assert place["import_path"] == "graderaudit.runners.harbor_agent:LimitedDocker"
    assert place["delete"] is True and set(place["env"].values()) == {""}
    # No folder of this machine is in a container.
    assert place["kwargs"] == {"auto_mounting": False} and "mounts" not in place
    # Harbor's own checks all stay on.
    assert "extra_docker_compose" not in place
    assert config["verifier"]["import_path"] == "graderaudit.runners.harbor_agent:CheckedVerifier"


def run(work: Path, monkeypatch: pytest.MonkeyPatch, program: str) -> tuple[str | None, str]:
    """Run ``program`` in place of Harbor. Returns why it was stopped, and what it printed."""
    monkeypatch.setattr(harbor, "_LAUNCH", harbor._SET_UP + program)
    work.mkdir(exist_ok=True)
    stopped = harbor._run(work, "graderaudit-x", 60, lambda done: None)
    return stopped, (work / "harbor.log").read_text()


def test_what_harbor_is_started_with(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("API_KEY", "secret")
    program = (
        "import json, resource\n"
        "print(json.dumps([dict(os.environ), tempfile.gettempdir(), sys.argv[1:], os.getcwd(),"
        " resource.getrlimit(resource.RLIMIT_FSIZE)]))"
    )
    work = (tmp_path / "work").resolve()
    stopped, said = run(work, monkeypatch, program)
    env, temporary, arguments, folder, limit = json.loads(said)
    assert stopped is None
    env.pop("__CF_USER_TEXT_ENCODING", None)  # macOS adds it
    env.pop("LC_CTYPE", None)  # and Python this one, where there is no locale
    # Harbor gets environment() with GIT_OFF laid over it: its own settings and the git-off ones.
    assert env == {**environment(work), **harbor.GIT_OFF}
    assert env["BUILDX_GIT_INFO"] == "false" and env["BUILDX_GIT_LABELS"] == "false"
    assert (temporary, folder) == (str(work / "tmp"), str(work / "cwd"))
    assert arguments == ["run", "--yes", "--config", str(work / "job.json")]
    assert limit == [harbor.LOGS_LIMIT] * 2


HARBOR_WRITES = """\
file = tempfile.TemporaryFile(buffering=0)
try:
    for _ in range(10):
        file.write(bytes(30_000))
except OSError:
    pass
print(os.fstat(file.fileno()).st_size)
"""
A_PROGRAM_WRITES = """\
import subprocess
file = tempfile.TemporaryFile()
zeros = ["dd", "if=/dev/zero", "bs=1000", "count=200"]
done = subprocess.run(zeros, stdout=file, stderr=subprocess.DEVNULL)
assert done.returncode != 0
print(os.fstat(file.fileno()).st_size)
"""


@pytest.mark.parametrize("program", [HARBOR_WRITES, A_PROGRAM_WRITES], ids=["harbor", "a program"])
def test_no_file_grows_past_the_limit(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, program: str
) -> None:
    """These files have no name, so nobody could count them in a folder."""
    monkeypatch.setattr(harbor, "LOGS_LIMIT", 100_000)
    _, said = run(tmp_path / "work", monkeypatch, program)
    assert said == "100000\n"


def test_harbor_is_stopped_if_it_takes_too_much_memory(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(harbor, "HARBOR_MEMORY", 1)
    stopped, _ = run(tmp_path / "work", monkeypatch, "import time; time.sleep(20)")
    assert stopped == "harbor_failed"
    assert "memory" in caplog.text


def test_memory_of_a_process(monkeypatch: pytest.MonkeyPatch) -> None:
    size = 64 * 1024**2
    program = f"held = b'x' * {size}; print(flush=True); input()"
    with subprocess.Popen(
        [sys.executable, "-c", program], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as process:
        assert process.stdout is not None
        process.stdout.readline()
        # What ps calls resident leaves out memory that is compressed or swapped out.
        monkeypatch.setattr(subprocess, "run", lambda *_, **__: pytest.fail("a program was asked"))
        assert size < harbor._memory_use(process.pid) < 4 * size
    assert harbor._memory_use(process.pid) == 0


# The first container is there at once. The client goes on to make another one 2 seconds later.
SLOW_CLIENT = """\
cd {folder}
case "$1" in
  compose) echo > container; sleep 2; echo > container ;;
  ps) [ ! -e container ] || printf 'abc\\t{name}\\n' ;;
  rm) rm container; echo > removed ;;
esac
"""
# Told to stop, it ends and leaves the client running.
HARBOR_STOPS = """\
import subprocess, time
def stop(*_):
    raise KeyboardInterrupt
def app():
    signal.signal(signal.SIGTERM, stop)
    subprocess.Popen(["docker", "compose", "up"])
    time.sleep(60)
"""
AN_AUDIT = """\
import sys
from pathlib import Path
from graderaudit.runners import harbor
imported = "from harbor.cli.main import app\\n"
assert harbor._LAUNCH.count(imported) == 1
harbor._LAUNCH = harbor._LAUNCH.replace(imported, sys.argv[3])
harbor._run(Path(sys.argv[1]), sys.argv[2], 60, lambda done: None)
"""


def appears(path: Path) -> bool:
    deadline = time.monotonic() + 10
    while not path.exists():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


def test_nothing_stays_behind_if_the_audit_is_killed(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the audit would have removed is removed by the process that is still there."""
    name, work = new_name(), tmp_path / "work"
    client = script(tmp_path / "bin/docker", SLOW_CLIENT.format(folder=tmp_path, name=name))
    monkeypatch.setenv("PATH", f"{client.parent}:/usr/bin:/bin")
    work.mkdir()
    audit = subprocess.Popen([sys.executable, "-c", AN_AUDIT, str(work), name, HARBOR_STOPS])
    try:
        assert appears(tmp_path / "container")
    finally:
        audit.kill()
        audit.wait()
    assert appears(tmp_path / "removed"), (work / "harbor.log").read_text()
    time.sleep(2.5)  # by now, the client would have made the other one
    assert not (tmp_path / "container").exists()


def is_gone(number: int) -> bool:
    """Wait for a process to end, 10 s at most. Nothing of a test stays behind."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(number, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    os.kill(number, signal.SIGKILL)
    return False


def test_a_client_that_harbor_left_running_is_ended(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It could go on creating a container after everything has been removed."""
    program = "import subprocess; print(subprocess.Popen(['sleep', '60']).pid)"
    _, said = run(tmp_path / "work", monkeypatch, program)
    assert is_gone(int(said))


# At the first look, Docker is still creating the container.
COMES_LATE = """\
cd {folder}
case "$1" in
  ps) echo >> looks; [ $(wc -l < looks) -lt 2 ] || [ -e removed ] || printf 'abc\\t{name}\\n' ;;
  rm) echo "$*" > removed ;;
esac
"""


def test_one_look_without_a_container_is_not_enough(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = new_name()
    client = script(tmp_path / "bin/docker", COMES_LATE.format(folder=tmp_path, name=name))
    monkeypatch.setenv("PATH", f"{client.parent}:/usr/bin:/bin")
    harbor._remove(name)
    assert (tmp_path / "removed").read_text() == "rm --force --volumes abc\n"


def test_harbors_own_log_counts_too(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(harbor, "LOGS_LIMIT", 100_000)
    program = (
        "import time\n"
        "open(os.path.join(tempfile.gettempdir(), 'small'), 'w').close()\n"
        "print('x' * 98_000, flush=True)\n"
        "time.sleep(20)"
    )
    stopped, said = run(tmp_path / "work", monkeypatch, program)
    assert (stopped, len(said)) == ("logs_limit", 98_001)


def test_only_the_end_of_the_log_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "harbor.log"
    log.write_bytes(b"x" * 10_000 + b"the end \xff")
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("it was read whole"))
    seen = harbor._end_of(log)
    assert seen.startswith("xxx") and seen.endswith("the end \ufffd") and len(seen) == 4000
    log.write_bytes(b"short")
    assert harbor._end_of(log) == "short"


# --- what comes out of a container


def test_size_counts_as_stated_and_as_stored(tmp_path: Path) -> None:
    with (tmp_path / "hollow").open("wb") as file:
        file.truncate(50 * 1024**3)
    assert harbor._disk_use(tmp_path) >= 50 * 1024**3


def test_many_small_files_count_too(tmp_path: Path) -> None:
    for number in range(20):
        (tmp_path / f"a{number}").mkdir()
        (tmp_path / f"a{number}/empty").touch()
    assert harbor._disk_use(tmp_path) >= 40 * 4096
    (tmp_path / "more").mkdir()
    assert harbor._disk_use(tmp_path / "a0", tmp_path / "a1", tmp_path / "none") == 2 * 4096


def test_links_are_not_followed(tmp_path: Path) -> None:
    (tmp_path / "far").mkdir()
    with (tmp_path / "far/hollow").open("wb") as file:
        file.truncate(1024**3)
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs/folder").symlink_to(tmp_path / "far")
    (tmp_path / "logs/file").symlink_to(tmp_path / "far/hollow")
    assert harbor._disk_use(tmp_path / "logs") == 2 * 4096


def repository(folder: Path, place: Path, ran: Path) -> None:
    """Make ``folder`` a git repository with settings of its own, which are in ``place``."""
    program = script(folder / "program", f"echo ran > '{ran}'")
    subprocess.run(["git", "init", "--quiet", "--bare", place], check=True, capture_output=True)
    for name, value in (("bare", "false"), ("worktree", folder), ("fsmonitor", program)):
        subprocess.run(["git", "config", "-f", place / "config", f"core.{name}", value], check=True)


@pytest.mark.parametrize("place", [".git", "."])
def test_the_kept_logs_are_no_repository(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    """An editor or a shell prompt asks git about the folder that the user is in."""
    compose(tmp_path / "bin", "2.39.3")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setattr(harbor, "require_daemon", lambda: None)
    task, ran = staged(tmp_path), tmp_path / "ran"
    logs = tmp_path / "jobs" / task.dir.name / "trial/agent"

    def ask() -> int:
        return subprocess.run(["git", "status"], cwd=logs, capture_output=True).returncode

    def leave(*_: object) -> None:
        repository(logs, logs / place, ran)
        (logs / "script.txt").write_text("said")
        (tmp_path / "harbor.log").touch()
        assert ask() == 0 and ran.exists()  # or this test shows nothing
        ran.unlink()

    monkeypatch.setattr(harbor, "_run", leave)
    observe_harbor(HarborTarget(id="x", path=tmp_path), [ORACLE], staged=task, work=tmp_path)
    assert ask() == 128 and not ran.exists()
    assert (logs / "script.txt").read_text() == "said"


def test_hidden_files_do_not_stay(tmp_path: Path) -> None:
    jobs, far = tmp_path / "jobs", tmp_path / "far"
    kept = ["a/agent/script.txt", "a/verifier/ahead", "a/verifier/more/x.git/log.txt"]
    gone = ["a/.x", "a/agent/.git/config", "a/verifier/more/.vscode/x.json", "a/verifier/Head"]
    for name in (*kept, *gone):
        script(jobs / name, "")
    script(far / "yours", "")
    (jobs / "a/.folder").symlink_to(far)
    (jobs / "a/.file").symlink_to(far / "yours")
    harbor._drop_hidden(jobs)
    assert sorted(str(p.relative_to(jobs)) for p in jobs.rglob("*") if not p.is_dir()) == kept
    assert (far / "yours").exists()


def hollow(path: Path) -> None:
    with path.open("wb") as file:
        file.truncate(50 * 1024**3)


@pytest.mark.parametrize("name", ["reward.txt", "reward.json"])
@pytest.mark.parametrize(
    "make",
    [
        lambda path: path.symlink_to(path.with_name("real")),
        lambda path: path.symlink_to("/nowhere"),
        lambda path: path.mkdir(),
        os.mkfifo,
        lambda path: path.write_bytes(b"1" * (16 * 1024 + 1)),
        hollow,
    ],
    ids=["link", "dead link", "folder", "pipe", "large", "hollow"],
)
def test_a_reward_file_that_is_not_read(
    tmp_path: Path, name: str, make: Callable[[Path], object]
) -> None:
    (tmp_path / "real").write_text("1")
    make(tmp_path / name)
    with pytest.raises(harbor.OddRewardFile, match=name):
        read_rewards(tmp_path)


def test_usual_reward_files(tmp_path: Path) -> None:
    assert read_rewards(tmp_path) == {}  # none at all is something that Harbor reports
    full = b" " * 16 * 1024
    (tmp_path / "reward.txt").write_text("1\n")
    (tmp_path / "reward.json").write_bytes(full)
    (tmp_path / "test-stdout.txt").write_bytes(b"x" * 100_000)
    assert read_rewards(tmp_path) == {"reward.txt": b"1\n", "reward.json": full}


def change_after_a_look(monkeypatch: pytest.MonkeyPatch, change: Callable[[], object]) -> None:
    """Change something once, right after the first time that a file was looked at."""
    left = [change]

    def then_change(look: Callable[..., Any]) -> Callable[..., Any]:
        def looked(*arguments: Any, **options: Any) -> Any:
            found = look(*arguments, **options)
            if left:
                left.pop()()
            return found

        return looked

    for name in ("stat", "lstat", "fstat"):
        monkeypatch.setattr(os, name, then_change(getattr(os, name)))


def test_the_file_that_was_looked_at_is_the_one_that_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reward = tmp_path / "reward.txt"
    reward.write_text("0")

    def swap() -> None:
        reward.unlink()
        reward.write_text("1")

    change_after_a_look(monkeypatch, swap)
    assert read_rewards(tmp_path) == {"reward.txt": b"0"}
    assert reward.read_text() == "1"


def test_a_reward_file_that_grows_is_not_read_to_its_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reward = tmp_path / "reward.txt"
    reward.write_text("1")

    def grow() -> None:
        with reward.open("ab") as file:
            file.write(b" " * 20_000)

    change_after_a_look(monkeypatch, grow)
    with pytest.raises(harbor.OddRewardFile, match=r"reward\.txt"):
        read_rewards(tmp_path)


# --- the limits of the containers


@pytest.mark.parametrize(
    ("given", "memory"),
    [
        ({}, "4096m"),
        ({"cpus": 1.0}, "4096m"),
        ({"mem_limit": "512m"}, "512m"),
        ({"mem_limit": "9000m"}, "9000m"),
        # Docker takes 0 for no limit.
        ({"mem_limit": "0m"}, "4096m"),
    ],
)
def test_every_container_has_limits(given: dict[str, Any], memory: str) -> None:
    before = {"services": {"main": given}}
    after = limit_containers(before, ["main", "filter"])
    assert after["services"]["main"] == {**given, "mem_limit": memory, "pids_limit": 4096}
    assert after["services"]["filter"] == {"mem_limit": "4096m", "pids_limit": 4096}
    assert before == {"services": {"main": given}}


# --- folders that a container made unlistable


@contextlib.contextmanager
def locked(folder: Path, mode: int) -> Iterator[None]:
    """``folder`` with ``mode``. pytest can remove it afterwards."""
    folder.chmod(mode)
    try:
        yield
    finally:
        with contextlib.suppress(FileNotFoundError):
            folder.chmod(0o700)


@pytest.mark.parametrize("mode", [0o000, 0o311, 0o600], ids=["closed", "no list", "no search"])
def test_a_folder_that_cannot_be_listed_is_over_the_limit(tmp_path: Path, mode: int) -> None:
    hidden = tmp_path / "logs/hidden"
    hidden.mkdir(parents=True)
    hollow(hidden / "big")
    with locked(hidden, mode):
        assert harbor._disk_use(tmp_path / "logs") > harbor.LOGS_LIMIT


def test_a_folder_that_is_gone_counts_as_nothing(tmp_path: Path) -> None:
    assert harbor._disk_use(tmp_path / "none") == 0


def observe_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, leave: Callable[[Path], object]
) -> Path:
    """Run an audit in which ``leave`` stands in for Harbor. Returns the folder of its job."""
    compose(tmp_path / "bin", "2.39.3")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setattr(harbor, "require_daemon", lambda: None)
    task = staged(tmp_path)

    def stand_in(work: Path, *_: object) -> None:
        (work / "harbor.log").touch()
        leave(work)

    monkeypatch.setattr(harbor, "_run", stand_in)
    observe_harbor(HarborTarget(id="x", path=tmp_path), [ORACLE], staged=task, work=tmp_path)
    return tmp_path / "jobs" / task.dir.name


def test_closed_folders_are_cleaned_up_too(
    user: Path,
    tmp_path: Path,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    far = tmp_path_factory.mktemp("far")  # not in the folder of the run
    closed: list[Path] = []

    def leave(work: Path) -> None:
        kept = next((work / "task").iterdir()).name
        download = work / "tmp/harbor-download-x"
        logs = work / "jobs" / kept / "trial/agent"
        for folder in (download / "inner", logs / "closed"):
            folder.mkdir(parents=True)
            (folder / ".envrc").write_text("said")
            (folder / "kept").write_text("said")
        (logs / "link").symlink_to(far)
        for folder, mode in ((download / "inner", 0o000), (download, 0o311), (logs / "closed", 0)):
            folder.chmod(mode)
            closed.append(folder)

    far.chmod(0o500)
    try:
        job_folder = observe_with(tmp_path, monkeypatch, leave)
        assert far.stat().st_mode & 0o777 == 0o500  # a link isn't followed
        assert not (tmp_path / "tmp").exists()
        inside = job_folder / "trial/agent/closed"
        assert sorted(os.listdir(inside)) == ["kept"]
    finally:
        far.chmod(0o700)
        for folder in reversed(closed):
            with contextlib.suppress(OSError):
                folder.chmod(0o700)


def test_what_cannot_be_removed_is_named(
    user: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    remove = shutil.rmtree

    def stubborn(path: Path, *arguments: Any, **options: Any) -> None:
        if Path(path).name != "tmp":
            remove(path, *arguments, **options)

    monkeypatch.setattr(shutil, "rmtree", stubborn)
    observe_with(tmp_path, monkeypatch, lambda work: (work / "tmp").mkdir())
    assert str(tmp_path / "tmp") in caplog.text
    assert "could not be removed" in caplog.text


# --- a Docker that stops answering


def test_a_failing_docker_does_not_keep_files_on_this_machine(
    user: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kept: list[Path] = []

    def leave(work: Path) -> None:
        verifier = work / "jobs/j/trial/verifier"
        for name in ("repo/HEAD", "repo/config", ".envrc"):
            script(verifier / name, "")
        (work / "tmp").mkdir()
        kept.append(verifier)
        # From here on, Docker can't list anything.
        script(tmp_path / "bin/docker", "exit 1")

    with pytest.raises(DockerError):
        observe_with(tmp_path, monkeypatch, leave)
    [verifier] = kept
    assert sorted(str(path.relative_to(verifier)) for path in verifier.rglob("*")) == [
        "repo",
        "repo/config",
    ]
    assert not [name for name in ("docker", "scripts", "tmp") if (tmp_path / name).exists()]


SOMETIMES = """\
cd {folder}
[ "$1" = image ] || exit 0
echo >> asked
[ $(wc -l < asked) -gt {fails} ] || {{ echo "content digest not found" >&2; exit 1; }}
printf '{name}:latest\\t{name}\\n'
"""


@pytest.mark.parametrize("fails", [0, 1, 3])
def test_a_list_that_fails_for_a_moment_is_asked_for_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: int
) -> None:
    """Docker's list of images fails while one of them is being removed, also by somebody else."""
    name = new_name()
    text = SOMETIMES.format(folder=tmp_path, fails=fails, name=name)
    client = script(tmp_path / "bin/docker", text)
    monkeypatch.setenv("PATH", f"{client.parent}:/usr/bin:/bin")
    assert left_over(name) == {"container": [], "network": [], "image": [f"{name}:latest"]}
    assert (tmp_path / "asked").read_text().count("\n") == fails + 1


def test_a_list_that_goes_on_failing_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise it would look as if nothing was left."""
    client = script(tmp_path / "bin/docker", SOMETIMES.format(folder=tmp_path, fails=99, name="x"))
    monkeypatch.setenv("PATH", f"{client.parent}:/usr/bin:/bin")
    with pytest.raises(DockerError, match="could not list each image: content digest not found"):
        left_over(new_name())


# --- the reason when the audit stopped Harbor


@pytest.mark.parametrize(
    ("stopped", "reason"),
    [
        ("logs_limit", "logs_limit"),
        ("harbor_timeout", "harbor_timeout"),
        ("harbor_failed", "harbor_failed"),
        (None, "CancelledError"),  # someone else ended it
    ],
)
def test_a_run_that_the_audit_stopped_says_why(
    user: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stopped: str | None,
    reason: str,
) -> None:
    """Harbor writes each run that it was asked to end as cancelled."""
    compose(tmp_path / "bin", "2.39.3")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setattr(harbor, "require_daemon", lambda: None)
    task = staged(tmp_path)

    def stand_in(work: Path, name: str, *_: object) -> str | None:
        (work / "harbor.log").touch()
        trial = work / "jobs" / name / "trial"
        trial.mkdir(parents=True)
        result = {
            "config": {"agent": {"name": "oracle"}},
            "exception_info": {"exception_type": "CancelledError", "exception_message": ""},
        }
        (trial / "result.json").write_text(json.dumps(result))
        return stopped

    monkeypatch.setattr(harbor, "_run", stand_in)
    seen = observe_harbor(HarborTarget(id="x", path=tmp_path), [ORACLE], staged=task, work=tmp_path)
    first, second = seen["reference"]
    assert first.reason == reason
    assert second.reason == (stopped or "no_result")  # this one has no result at all
