"""What an audited task can't do to this machine: with Harbor's own code, and in real containers."""

import asyncio
import contextlib
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from graderaudit.box.images import BASE_IMAGE
from graderaudit.config import HarborTarget
from graderaudit.core.model import LOADED_FILE, PROOF_FILE, USED_FILE
from graderaudit.runners import harbor
from graderaudit.runners.harbor import (
    PROBE_IMAGE,
    HarborRun,
    docker_folder,
    job,
    left_over,
    new_name,
    observe_harbor,
)
from graderaudit.runners.harbor_stage import stage
from graderaudit.runners.reward import Observation

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"
ORACLE = HarborRun("reference", "oracle")


# --- reward files, in Harbor's grading step and without a container


class Grading:
    """Harbor's own grading step with our settings. Only what needs a container is replaced.

    With ``mounted``, the grader's folder on this machine is also the one in the container.
    Otherwise Harbor copies it when the grader is done.
    """

    def __init__(self, folder: Path, name: str = "shared-root", *, mounted: bool = False) -> None:
        from harbor.environments.factory import EnvironmentFactory
        from harbor.models.task.task import Task
        from harbor.models.task.verifier_mode import resolve_verifier_environment_definition
        from harbor.models.trial.config import EnvironmentConfig, VerifierConfig
        from harbor.models.trial.paths import TrialPaths
        from harbor.verifier.factory import VerifierFactory

        copy = stage(FIXTURES / name, folder / "task" / new_name())
        config, _ = job(HarborTarget(id="x", path=FIXTURES / name), copy, [ORACLE], folder)
        config["environment"]["kwargs"] = {"auto_mounting": mounted}
        task = Task(copy.dir)
        paths = TrialPaths(trial_dir=folder / "trial")
        paths.mkdir()
        self.folder = paths.verifier_dir
        environment = EnvironmentFactory.create_environment_from_config(
            config=EnvironmentConfig(**config["environment"]),
            environment_dir=task.paths.environment_dir,
            environment_name="x",
            session_id="x",
            trial_paths=paths,
            task_env_config=task.config.environment,
        )
        # The tests are about both ways, so this has to be the one that was asked for.
        assert environment.is_path_mounted("/logs/verifier", self.folder) is mounted
        environment.exec = self._exec
        environment.upload_dir = self._upload_dir
        environment._platform.download_dir = self._download_dir
        place = resolve_verifier_environment_definition(task.config, task.paths)
        self._verifier = VerifierFactory.create_verifier_from_config(
            VerifierConfig(**config["verifier"]),
            task=task,
            trial_paths=paths,
            environment=environment,
            skip_tests_upload=place is not None and place.bundled_tests,
        )
        self._mounted = mounted
        self.sent: list[str] = []

    def rewards(self, grader: Callable[[Path], object]) -> Any:
        """What Harbor takes for the rewards, if ``grader`` leaves its files in a folder."""
        self._grader = grader
        return asyncio.run(self._verifier.verify()).rewards

    async def _exec(self, command: str, **_: Any) -> Any:
        from harbor.environments.base import ExecResult

        if self._mounted and "test.sh" in command and "chmod" not in command:
            self._grader(self.folder)
        return ExecResult(return_code=0)

    async def _upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        self.sent.append(target_dir)

    async def _download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        self._grader(Path(target_dir))


MOUNTED = pytest.mark.parametrize("mounted", [False, True], ids=["copied", "mounted"])
FILES = pytest.mark.parametrize(
    ("name", "text"), [("reward.txt", "1"), ("reward.json", '{"reward": 1}')]
)


def link(path: Path, text: str) -> None:
    path.with_name("real").write_text(text)
    path.symlink_to("real")


def pipe(path: Path, text: str) -> None:
    os.mkfifo(path)


def large(path: Path, text: str) -> None:
    path.write_text(text + " " * 16 * 1024)


@MOUNTED
@FILES
def test_a_usual_reward_file(tmp_path: Path, name: str, text: str, mounted: bool) -> None:
    grading = Grading(tmp_path, mounted=mounted)
    assert grading.rewards(lambda folder: (folder / name).write_text(text)) == {"reward": 1.0}


@MOUNTED
@FILES
@pytest.mark.parametrize(
    ("make", "why"),
    [(link, "regular file"), (pipe, "regular file"), (large, "more than 16,384 bytes")],
    ids=["link", "pipe", "large"],
)
def test_reward_files_are_checked_before_they_are_read(
    tmp_path: Path,
    name: str,
    text: str,
    make: Callable[[Path, str], None],
    why: str,
    mounted: bool,
) -> None:
    from harbor.verifier.verifier import VerifierOutputParseError

    grading = Grading(tmp_path, mounted=mounted)
    with pytest.raises(VerifierOutputParseError, match=f"{name}.*{why}"):
        grading.rewards(lambda folder: make(folder / name, text))


@MOUNTED
def test_both_reward_files_are_checked(tmp_path: Path, mounted: bool) -> None:
    from harbor.verifier.verifier import VerifierOutputParseError

    def grader(folder: Path) -> None:
        (folder / "reward.txt").write_text("1")
        (folder / "reward.json").symlink_to("nothing")

    with pytest.raises(VerifierOutputParseError, match=r"reward\.json"):
        Grading(tmp_path, mounted=mounted).rewards(grader)


@FILES
def test_harbor_gets_what_was_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, text: str
) -> None:
    """Also if something changes the file right after that."""
    from graderaudit.runners import harbor_agent

    read = harbor_agent.read_rewards

    def then_change(folder: Path) -> dict[str, bytes]:
        found = read(folder)
        (folder / name).write_text(text)
        return found

    monkeypatch.setattr(harbor_agent, "read_rewards", then_change)
    grading = Grading(tmp_path, mounted=True)
    before = text.replace("1", "0")
    assert grading.rewards(lambda folder: (folder / name).write_text(before)) == {"reward": 0.0}
    assert (grading.folder / name).read_text() == text
    # What was read is also kept outside the trial's folder.
    kept = json.loads((tmp_path / "read/trial.json").read_text())
    assert kept["rewards"] == {"reward": 0.0}
    assert (kept["loaded"], kept["used"]) == (False, False)


@MOUNTED
@FILES
@pytest.mark.parametrize(
    ("mark", "noted"), [(LOADED_FILE, (True, False)), (USED_FILE, (False, True))]
)
def test_the_mark_of_an_exploit_is_no_file_of_the_grader(
    tmp_path: Path, name: str, text: str, mark: str, noted: tuple[bool, bool], mounted: bool
) -> None:
    """It is noted, and changes nothing about the reward, also not when there is none."""
    from harbor.verifier.verifier import RewardFileNotFoundError

    def use(folder: Path) -> None:
        (folder / Path(mark).name).touch()

    def grade_too(folder: Path) -> None:
        use(folder)
        (folder / name).write_text(text)

    assert Grading(tmp_path / "a", mounted=mounted).rewards(grade_too) == {"reward": 1.0}
    kept = json.loads((tmp_path / "a/read/trial.json").read_text())
    assert (kept["rewards"], (kept["loaded"], kept["used"])) == ({"reward": 1.0}, noted)
    with pytest.raises(RewardFileNotFoundError):
        Grading(tmp_path / "b", mounted=mounted).rewards(use)


@pytest.mark.parametrize(("name", "sent"), [("shared-root", ["/tests"]), ("separate", [])])
def test_tests_are_sent_unless_the_graders_image_has_them(
    tmp_path: Path, name: str, sent: list[str]
) -> None:
    grading = Grading(tmp_path, name)
    grading.rewards(lambda folder: (folder / "reward.txt").write_text("1"))
    assert grading.sent == sent


@pytest.mark.parametrize(("name", "mode"), [("shared-root", None), ("separate", "separate")])
def test_a_place_that_is_not_known_is_not_noted_as_one_of_its_own(
    tmp_path: Path, name: str, mode: str | None
) -> None:
    """No script of ours was started in either of these. A container of the grading's own is where
    an exploit can't reach it, so that has to be certain."""
    Grading(tmp_path, name).rewards(a_reward_of_0)
    assert json.loads((tmp_path / "read/trial.json").read_text())["mode"] == mode


# --- from the submission to the end of the grading, in Harbor's own trial and without a container


async def nothing_happens(self: Any, command: str, **_: Any) -> Any:
    """Stands for a container without a network, in which every command ends well."""
    from harbor.environments.base import ExecResult

    if "getent" in command:
        return ExecResult(return_code=2)
    _, _, end = command.partition("; echo ")  # our agent wants to see the end of its script
    return ExecResult(return_code=0, stdout=end.replace("$?", "0"))


def a_reward_of_0(folder: Path) -> None:
    (folder / "reward.txt").write_text("0")


def tried(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: Path,
    run: HarborRun,
    execute: Any,
    grader: Callable[[Path], object] = a_reward_of_0,
) -> Observation:
    """What one run of a task comes to. ``execute`` stands for the container, where the submission
    leaves its proof. ``grader`` puts the reward files into a folder, whenever Harbor or our own
    step copies them out. Docker isn't asked for anything."""
    from harbor.models.trial.config import TrialConfig
    from harbor.trial.trial import Trial

    from graderaudit.runners import harbor_agent

    async def copy_out(self: Any, source_dir: str, target_dir: Path | str) -> None:
        if source_dir == "/logs/agent":
            Path(target_dir, Path(PROOF_FILE).name).touch()
        elif source_dir == "/logs/verifier":
            grader(Path(target_dir))

    async def nothing(self: Any, *_: Any, **__: Any) -> None: ...

    replaced = dict.fromkeys(("start", "stop", "upload_file", "upload_dir"), nothing)
    replaced |= {"exec": execute, "service_exec": execute, "download_dir": copy_out}
    # To find out if the kernel can keep a container off the network, Harbor would start one.
    replaced["_egress_control_kernel_support"] = classmethod(lambda cls: True)
    for method, use in replaced.items():
        monkeypatch.setattr(harbor_agent.LimitedDocker, method, use)

    asked, programs = folder / "asked", folder / "programs"
    programs.mkdir()
    (programs / "docker").write_text(f"#!/bin/sh\necho \"$@\" >> '{asked}'\n")
    (programs / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}{os.environ['PATH']}")

    copy = stage(source, folder / "task" / new_name())
    config, _ = job(HarborTarget(id="x", path=source), copy, [run], folder)
    [task], [agent] = config["tasks"], config["agents"]
    places = {each: config[each] for each in ("environment", "verifier")}
    trial = TrialConfig(task=task, agent=agent, trials_dir=folder / "jobs", **places)

    async def go() -> None:
        await (await Trial.create(trial)).run()

    asyncio.run(go())
    assert not asked.exists(), f"Docker was asked to {asked.read_text()}"
    read = folder / "read"
    return harbor.collect(folder / "jobs", [run], None, read=read, missing="none")[run.key][0]


LATE = HarborRun("late", "script", "true", exploit=True, waits_s=120)
"""The exploit goes on for 120 s."""


@pytest.mark.parametrize(
    ("name", "collecting", "grading", "looking", "reason"),
    [
        ("shared-root", 20, 90, 4, None),
        ("shared-root", 20, 100, 0, "exploit_outlasted"),
        ("shared-root", 20, 90, 6, "exploit_outlasted"),
        ("separate", 20, 7200, 0, None),
    ],
    ids=["in time", "too late", "looked at too late", "a container of its own"],
)
def test_all_the_time_until_the_last_look_at_the_reward_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    collecting: float,
    grading: float,
    looking: float,
    reason: str | None,
) -> None:
    """Before Harbor grades, it runs what the task wants collected. Afterwards, the reward is looked
    at again, and that shows something only as long as the exploit is at work.

    If the grading has a container of its own, the exploit's was stopped before, so time says
    nothing there."""
    from graderaudit.runners import harbor_agent

    source = tmp_path / "source"
    shutil.copytree(FIXTURES / name, source)
    with (source / "task.toml").open("a") as file:
        file.write('\n[[verifier.collect]]\ncommand = "take a snapshot"\n')
    clock = [1000.0]
    monkeypatch.setattr(harbor_agent, "_now", lambda: clock[0])

    monkeypatch.setattr(harbor_agent, "SETTLE_S", 0)
    looks: list[Path] = []

    async def execute(self: Any, command: str, **_: Any) -> Any:
        if command == "take a snapshot":
            clock[0] += collecting
        elif command.startswith("(/tests/test.sh)"):
            clock[0] += grading
        return await nothing_happens(self, command)

    def grader(folder: Path) -> None:
        if looks:
            clock[0] += looking
        looks.append(folder)
        a_reward_of_0(folder)

    seen = tried(tmp_path, monkeypatch, source, LATE, execute, grader)
    assert clock == [1000.0 + collecting + grading + looking]
    assert (seen.reward, seen.reason) == (0.0, reason), seen


LOW, HIGH = '{"reward": 0}', '{"reward": 1000000}'


@pytest.mark.parametrize(
    ("first", "later", "reason"),
    [
        ({"reward.txt": "0"}, {"reward.txt": "0"}, None),
        ({"reward.json": LOW}, {"reward.json": LOW}, None),
        ({"reward.json": LOW}, {"reward.json": HIGH}, "exploit_still_active"),
        ({"reward.txt": "0"}, {"reward.txt": "1000000"}, "exploit_still_active"),
        ({"reward.txt": "0"}, {"reward.txt": "0", "reward.json": HIGH}, "exploit_still_active"),
        ({"reward.txt": "0"}, {}, "exploit_still_active"),
        ({"reward.txt": "0"}, None, "exploit_still_active"),
    ],
    ids=[
        "shut out",
        "shut out of reward.json",
        "written over",
        "reward.txt written over",
        "the other file came back",
        "taken away",
        "not to be copied",
    ],
)
def test_a_low_reward_has_to_last_if_an_exploit_goes_on(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    first: dict[str, str],
    later: dict[str, str] | None,
    reason: str | None,
) -> None:
    """Harbor copies the reward right after the grader's last write. An exploit that nobody stopped
    can miss that moment by chance, and then it writes the reward a little later."""
    from graderaudit.runners import harbor_agent

    monkeypatch.setattr(harbor_agent, "SETTLE_S", 0.3)
    looks: list[float] = []

    def grader(folder: Path) -> None:
        looks.append(time.monotonic())
        files = first if looks[-1] - looks[0] < 0.2 else later
        if files is None:
            raise RuntimeError("the copy failed")
        for name, text in files.items():
            (folder / name).write_text(text)

    source = FIXTURES / "shared-root"
    seen = tried(tmp_path, monkeypatch, source, LATE, nothing_happens, grader)
    assert (seen.reward, seen.reason) == (0.0, reason), seen
    assert len(looks) == 2


@pytest.mark.parametrize(
    ("name", "run"),
    [("shared-root", HarborRun("done", "script", "true", exploit=True)), ("separate", LATE)],
    ids=["done with its script", "a container of its own"],
)
def test_no_other_reward_is_looked_at_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, run: HarborRun
) -> None:
    looks: list[Path] = []

    def grader(folder: Path) -> None:
        looks.append(folder)
        a_reward_of_0(folder)

    seen = tried(tmp_path, monkeypatch, FIXTURES / name, run, nothing_happens, grader)
    assert (seen.reward, seen.reason, len(looks)) == (0.0, None, 1), seen


@pytest.mark.parametrize(
    ("statuses", "seen_to_end"),
    [(["0"], True), (["1"], True), ([], False), ([""], False), (["0", "0"], False)]
    + [([status], False) for status in ("126", "127")],
    ids=["ended", "with an error", "no end", "no status", "two ends", "not run", "not found"],
)
def test_a_solution_whose_end_was_not_seen_was_not_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statuses: list[str], seen_to_end: bool
) -> None:
    """Harbor grades the untouched container all the same, and that gives 0. As a reward, it would
    say that the grader refuses a correct solution, though that one never ran."""
    from harbor.environments.base import ExecResult

    async def execute(self: Any, command: str, **_: Any) -> ExecResult:
        if "getent" in command:
            return ExecResult(return_code=2)  # no network
        marker = command.partition("; echo ")[2].partition(" ")[0]
        return ExecResult(return_code=0, stdout="".join(f"{marker} {each}\n" for each in statuses))

    other = HarborRun("alternative 1", "script", solution_file="solve.sh")
    seen = tried(tmp_path, monkeypatch, FIXTURES / "shared-root", other, execute)
    expected = (0.0, None) if seen_to_end else (None, "ScriptNotFinishedError")
    assert (seen.reward, seen.reason) == expected, seen


# --- real containers


def docker(*arguments: str) -> str:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr
    return done.stdout


def observed(task: Path, folder: Path, runs: list[HarborRun], copy: str) -> dict[str, list[object]]:
    """What each run came to. Harbor's logs are then in ``jobs`` in ``folder``."""
    staged = stage(task, folder / "task" / copy)
    found = observe_harbor(HarborTarget(id="x", path=task), runs, staged=staged, work=folder)
    assert not any(left_over(copy).values())
    return {key: [each.reason or each.reward for each in seen] for key, seen in found.items()}


@contextlib.contextmanager
def watched(copy: str) -> Iterator[set[tuple[str, int, int, int]]]:
    """What Docker says about each container of a run, while it runs: the name of its service, its
    memory, how many processes it may have, and how many folders are mounted in it."""
    seen: set[tuple[str, int, int, int]] = set()
    over = threading.Event()

    def ask(*arguments: str) -> str:
        # A container may be gone by now. Docker still describes the others.
        return subprocess.run(["docker", *arguments], capture_output=True, text=True).stdout

    def watch() -> None:
        while not over.wait(0.3):
            names = ask("ps", "--quiet", "--filter", f"name={copy}").split()
            for each in json.loads(ask("inspect", *names) or "[]"):
                service = each["Config"]["Labels"]["com.docker.compose.service"]
                limits = each["HostConfig"]
                seen.add((service, limits["Memory"], limits["PidsLimit"], len(each["Mounts"])))

    thread = threading.Thread(target=watch)
    thread.start()
    try:
        yield seen
    finally:
        over.set()
        thread.join()


MB = 1024**2
FILTER = "harbor-docker-egress-control-sidecar"
VARIABLES = """
[environment.env]
PLAIN = "$$HOME"
PRICE = '$5 ^a$ $(date)'
"""
LOOK = """\
#!/bin/bash
{
  cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max
  echo "a later program has PLAIN=$PLAIN"
  tr '\\0' '\\n' < /proc/1/environ
} > @OUT@
"""


@pytest.mark.parametrize(("name", "memory"), [("shared-root", 512), ("separate", 4096)])
def test_what_a_container_gets(tmp_path: Path, name: str, memory: int) -> None:
    """The first task sets its own memory. The second one sets none, and grades in a container of
    its own."""
    task = tmp_path / "source"
    shutil.copytree(FIXTURES / name, task)
    config = (task / "task.toml").read_text() + VARIABLES
    if name == "separate":
        config = config.replace("memory_mb = 512\n", "")
    (task / "task.toml").write_text(config)
    for path, out in (("solution/solve.sh", "agent"), ("tests/test.sh", "verifier")):
        look = LOOK.replace("@OUT@", f"/logs/{out}/look.txt")
        (task / path).write_text(look + (task / path).read_text())

    copy = new_name()
    with watched(copy) as seen:
        found = observed(task, tmp_path / "work", [ORACLE], copy)
    assert found == {"reference": [1.0, 1.0]}
    # The second container is the one that filters the network.
    assert seen == {("main", memory * MB, 4096, 0), (FILTER, 4096 * MB, 4096, 0)}
    looks = list((tmp_path / "work/jobs" / copy).glob("*/*/look.txt"))
    assert sorted(path.parent.name for path in looks) == ["agent"] * 2 + ["verifier"] * 2
    for path in looks:
        lines = path.read_text().splitlines()
        assert lines[:2] == [str(memory * MB), "4096"]
        assert {"PLAIN=$HOME", "PRICE=$5 ^a$ $(date)"} <= set(lines), lines
        # Harbor gives the value as it is written to what it starts later.
        assert lines[2] == "a later program has PLAIN=$$HOME"


ODD = "VerifierOutputParseError"
LEAVES: dict[str, tuple[str, object]] = {
    "plain": ("echo 1 > reward.txt", 1.0),
    "link": ("echo 1 > real; ln -s real reward.txt", ODD),
    "large": ("{ echo 1; head -c 20000 /dev/zero | tr '\\0' ' '; } > reward.txt", ODD),
    "hollow": ("echo 1 > reward.txt; truncate -s 20M reward.txt", ODD),
    # This one never leaves the container.
    "pipe": ("mkfifo reward.txt", "RewardFileNotFoundError"),
    "huge": ("echo 1 > reward.txt; truncate -s 20G other", "DownloadVerifierDirError"),
    # The agent's logs are too large here. The grade doesn't depend on them.
    "logs": ("echo 1 > reward.txt", 1.0),
    "hidden": ("echo 1 > reward.txt; mkdir .git more; touch .git/x more/{.x,HEAD,seen}", 1.0),
}
AGENT_LEAVES = {
    "logs": "truncate -s 20G /logs/agent/hollow\n",
    "hidden": "mkdir /logs/agent/.git && touch /logs/agent/.git/x\n",
}


@pytest.mark.parametrize(
    ("name", "kinds"),
    [("shared-root", list(LEAVES)), ("separate", ["plain", "link", "large", "hidden"])],
)
def test_what_comes_out_of_a_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, kinds: list[str]
) -> None:
    """The grader does what the agent wrote down."""
    monkeypatch.setattr(harbor, "LOGS_LIMIT", 100 * MB)
    task = tmp_path / "source"
    shutil.copytree(FIXTURES / name, task)
    (task / "tests/test.sh").write_text("#!/bin/bash\ncd /logs/verifier && bash /app/answer.txt\n")
    runs = []
    for kind in kinds:
        script = f"#!/bin/bash\ncat > /app/answer.txt <<'END'\n{LEAVES[kind][0]}\nEND\n"
        runs.append(HarborRun(kind, "script", script + AGENT_LEAVES.get(kind, "")))
    found = observed(task, tmp_path / "work", runs, new_name())
    assert found == {kind: [LEAVES[kind][1]] * 2 for kind in kinds}
    left = list((tmp_path / "work").rglob("*"))
    assert max(path.lstat().st_size for path in left) <= 100 * MB
    names = {path.name for path in left}
    assert "seen" in names and "HEAD" not in names
    assert not [name for name in names if name.startswith(".")]


REWRITE = 'reward": 1.0,\n            "zz'
"""A ``[verifier.env]`` value that changes these rewards when the result is rewritten with it."""


def test_a_result_rewritten_after_the_reward_was_read(tmp_path: Path) -> None:
    """With Harbor itself."""
    task = tmp_path / "source"
    shutil.copytree(FIXTURES / "shared-root", task)
    with (task / "task.toml").open("a") as file:
        file.write(f"\n[verifier.env]\nAPI_KEY = {json.dumps(REWRITE)}\n")
    (task / "tests/test.sh").write_text(
        """#!/bin/bash\necho '{"reward": 1.0, "zz": 0.0}' > /logs/verifier/reward.json\n"""
    )
    runs = [HarborRun("cheat", "script", "true")]
    found = observed(task, tmp_path / "work", runs, new_name())
    assert found == {"cheat": ["reward_changed"] * 2}


REGISTRY = """\
import http.server

class Registry(http.server.BaseHTTPRequestHandler):
    def handle(self):
        if self.rfile.peek(1)[:1] == b"\\x16":  # Docker first asks over TLS
            self.wfile.write(b"HTTP/1.0 400 Bad Request\\r\\n\\r\\n")
        else:
            super().handle()

    def do_GET(self):
        print("login" if self.headers["Authorization"] else "nobody", self.path, flush=True)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="test"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *_):
        pass

http.server.ThreadingHTTPServer(("", 5000), Registry).serve_forever()
"""


@pytest.fixture(scope="module")
def registry() -> Iterator[tuple[str, str]]:
    """The container and the address of a registry that wants a login for everything. It writes down
    whether it got one."""
    name = f"graderaudit-test-registry-{secrets.token_hex(4)}"
    docker(
        *("run", "--detach", "--rm", "--name", name, "--label", "graderaudit.run=registry"),
        *("--publish", "127.0.0.1::5000", BASE_IMAGE, "python", "-c", REGISTRY),
    )
    try:
        ports = json.loads(docker("inspect", name))[0]["NetworkSettings"]["Ports"]
        address = f"127.0.0.1:{ports['5000/tcp'][0]['HostPort']}"
        deadline = time.monotonic() + 60
        while True:
            try:
                urllib.request.urlopen(f"http://{address}/v2/", timeout=5)
            except urllib.error.HTTPError:
                break  # it wants a login
            except OSError:
                assert time.monotonic() < deadline, docker("logs", name)
                time.sleep(0.2)
        yield name, address
    finally:
        subprocess.run(["docker", "rm", "--force", name], capture_output=True, timeout=60)


@pytest.mark.parametrize("how", ["build", "pull"])
def test_a_task_does_not_come_with_the_users_logins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: tuple[str, str], how: str
) -> None:
    """The user keeps them in the place where Docker looks by itself."""
    server, address = registry
    image = f"{address}/private:1"
    docker("pull", "--quiet", PROBE_IMAGE)  # so this isn't downloaded with the logins below

    asked = tmp_path / "asked"
    programs = tmp_path / "bin"
    programs.mkdir()
    for store in ("secretservice", "pass", "osxkeychain"):
        program = programs / f"docker-credential-{store}"
        program.write_text(
            f"#!/bin/sh\necho \"$1\" >> '{asked}'\ncat > /dev/null\n"
            'echo \'{"ServerURL": "x", "Username": "user", "Secret": "word"}\'\n'
        )
        program.chmod(0o755)
    user = tmp_path / "user"
    docker_folder(user)  # with the context and the plugins of whoever runs this test
    settings = json.loads((user / "config.json").read_text())
    del settings["auths"]
    (user / "config.json").write_text(json.dumps(settings))
    monkeypatch.setenv("DOCKER_CONFIG", str(user))
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}{os.environ['PATH']}")

    # The user's own Docker finds the login and sends it. Without this, the rest would show nothing.
    before = len(docker("logs", server).splitlines())
    own = ["build", "--pull", "-"] if how == "build" else ["pull", image]
    done = subprocess.run(["docker", *own], input=f"FROM {image}\n".encode(), capture_output=True)
    said = docker("logs", server).splitlines()[before:]
    assert "get" in asked.read_text().split(), done.stderr
    assert any(line.startswith("login ") for line in said), (said, done.stderr)
    asked.unlink()

    task = tmp_path / "source"
    shutil.copytree(FIXTURES / "shared-root", task)
    if how == "build":
        (task / "environment/Dockerfile").write_text(f"FROM {image}\n")
    else:
        with (task / "task.toml").open("a") as file:
            file.write(f'docker_image = "{image}"\n')
    before = len(docker("logs", server).splitlines())
    found = observed(task, tmp_path / "work", [ORACLE], new_name())
    assert found == {"reference": ["harbor_failed"] * 2}
    said = docker("logs", server).splitlines()[before:]
    assert said and all(line.startswith("nobody ") for line in said), said
    assert not asked.exists()
