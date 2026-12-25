"""What a box allows, measured from inside one."""

import json
import subprocess
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from test_lost_host import daemon

from graderaudit.box.docker import OUTPUT_LIMIT, BoxResult, cleanup, control, run_box
from graderaudit.box.images import BASE_IMAGE, ImageBuildFailed, image_for

pytestmark = pytest.mark.docker

INSPECT = """\
import errno, json, os, socket, subprocess
from pathlib import Path

def error(action):
    try:
        action()
    except OSError as exc:
        return errno.errorcode[exc.errno]

status = dict(line.split(":\\t", 1) for line in Path("/proc/self/status").read_text().splitlines())
up = [p.parent.name for p in Path("/sys/class/net").glob("*/flags") if int(p.read_text(), 16) & 1]
limits = {n: Path("/sys/fs/cgroup", n).read_text().strip()
          for n in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
def runs(folder):
    path = Path(folder, "script")
    path.write_text("#!/bin/sh\\n")
    path.chmod(0o755)
    return error(lambda: subprocess.run([path], check=True))

Path("/work/new").write_text("x")
Path("/tmp/new").write_text("x")
print(json.dumps({
    "up": up,
    "routes": Path("/proc/net/route").read_text().splitlines()[1:],
    "connect": error(lambda: socket.create_connection(("1.1.1.1", 443), timeout=3)),
    "uid": [os.getuid(), os.getgid()],
    "root": error(lambda: Path("/x").write_text("x")),
    "home": error(lambda: Path("/usr/x").write_text("x")),
    "capabilities": [int(status[n], 16) for n in ("CapEff", "CapPrm", "CapBnd", "CapAmb")],
    "no_new_privileges": status["NoNewPrivs"].strip(),
    "sandbox": os.environ["GRADERAUDIT_SANDBOX"],
    "runs": {name: runs(name) for name in ("/work", "/tmp", "/dev/shm")},
    "file": Path("a/b.txt").read_text(),
    "limits": limits,
}))
"""


@pytest.fixture
def run_id() -> Iterator[str]:
    """Also checks that nothing is left of the run."""
    value = uuid.uuid4().hex
    yield value
    left = control("ps", "-aq", "--filter", f"label=graderaudit.run={value}")
    assert left.returncode == 0
    assert left.stdout == b""


def python(source: str, run_id: str, timeout_s: float = 20) -> BoxResult:
    files = {"main.py": source.encode(), "a/b.txt": b"hello"}
    return run_box(
        image_for(None), files, ["python", "main.py"], run_id=run_id, timeout_s=timeout_s
    )


def test_box_has_no_network_or_privileges(run_id: str) -> None:
    result = python(INSPECT, run_id)
    assert result.exit_code == 0, result.stderr
    seen = json.loads(result.stdout)
    assert seen["up"] == ["lo"]  # some kernels add other devices, which are down
    assert seen["routes"] == []
    assert seen["connect"] == "ENETUNREACH"
    assert seen["uid"] == [1000, 1000]
    assert seen["root"] == seen["home"] == "EROFS"
    assert seen["capabilities"] == [0, 0, 0, 0]
    assert seen["no_new_privileges"] == "1"
    assert seen["sandbox"] == "1"
    assert seen["runs"] == {"/work": None, "/tmp": "EACCES", "/dev/shm": "EACCES"}
    assert seen["file"] == "hello"
    assert seen["limits"] == {
        "memory.max": str(1024**3),
        "memory.swap.max": "0",
        "pids.max": "256",
        "cpu.max": "100000 100000",
    }


def test_hang_flood_and_leftovers_are_contained(run_id: str) -> None:
    hang = python("print('started', flush=True)\nwhile True: pass", run_id, timeout_s=4)
    assert (hang.exit_code, hang.timed_out, hang.capped) == (None, True, False)
    assert hang.stdout == b"started\n"
    assert hang.duration_s < 20

    for stream in ("stdout", "stderr"):
        source = f"import sys\nfor _ in range(50): sys.{stream}.write('x' * 1024 * 1024)"
        flood = python(source, run_id)
        assert (flood.exit_code, flood.timed_out, flood.capped) == (None, False, True)
        assert len(getattr(flood, stream)) == OUTPUT_LIMIT

    leftover = python(
        "import subprocess\n"
        "subprocess.Popen(['sleep', '60'], start_new_session=True)\n"
        "print('done')",
        run_id,
    )
    assert (leftover.exit_code, leftover.stdout) == (0, b"done\n")
    assert leftover.duration_s < 15


def test_exit_codes_are_the_commands_own(run_id: str) -> None:
    """125 to 127 are also what the Docker client uses for its own failures."""
    for code in (3, 125, 127):
        assert python(f"raise SystemExit({code})", run_id).exit_code == code


def test_only_marked_files_can_be_run(run_id: str) -> None:
    files = {"yes.sh": b"#!/bin/sh\necho ran\n", "no.sh": b"#!/bin/sh\necho ran\n"}
    result = run_box(
        image_for(None),
        files,
        ["sh", "-c", "./yes.sh; ./no.sh"],
        run_id=run_id,
        executable={"yes.sh"},
    )
    assert (result.exit_code, result.stdout) == (126, b"ran\n")


def test_the_users_proxies_stay_out(
    run_id: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Docker's client passes them to every container, with any password in them."""
    image = image_for(None)
    monkeypatch.setenv("DOCKER_HOST", daemon())
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))
    kinds = ("httpProxy", "httpsProxy", "ftpProxy", "allProxy", "noProxy")
    proxies = {kind: "http://user:hunter2@proxy.invalid" for kind in kinds}
    (tmp_path / "config.json").write_text(json.dumps({"proxies": {"default": proxies}}))
    plain = control("run", "--rm", "--network", "none", image, "env")
    assert plain.stdout.count(b"hunter2") == 10, plain.stderr
    result = run_box(image, {}, ["env"], run_id=run_id)
    assert result.exit_code == 0
    assert b"hunter2" not in result.stdout


def test_cleanup_removes_only_its_own_run(run_id: str) -> None:
    other = uuid.uuid4().hex
    try:
        for label in (run_id, other):
            started = control(
                *("run", "-d", "--rm", "--network", "none", "--label", f"graderaudit.run={label}"),
                *(image_for(None), "sleep", "60"),
            )
            assert started.returncode == 0, started.stderr
        cleanup(run_id)
        listed = control("ps", "-aq", "--filter", f"label=graderaudit.run={other}")
        assert len(listed.stdout.split()) == 1
    finally:
        cleanup(other)


def test_base_image_covers_both_platforms() -> None:
    for _ in range(3):  # asks the registry, which can fail for a moment
        try:
            listed = subprocess.run(
                ["docker", "buildx", "imagetools", "inspect", "--raw", BASE_IMAGE],
                capture_output=True,
                timeout=60,
            )
            if listed.returncode == 0:
                break
            problem = listed.stderr.decode()
        except subprocess.TimeoutExpired as exc:
            problem = str(exc)
        time.sleep(5)
    else:
        pytest.fail(problem)
    digests = {
        (m["platform"]["os"], m["platform"]["architecture"]): m["digest"]
        for m in json.loads(listed.stdout)["manifests"]
    }
    assert digests["linux", "amd64"].startswith("sha256:c0f2c86bffc7")
    assert digests["linux", "arm64"].startswith("sha256:94f81d83e0b4")


def test_requirements_are_installed(tmp_path: Path, run_id: str) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(f"iniconfig==2.3.0  # {run_id}\n")
    image = image_for(requirements)
    try:
        source = "from importlib.metadata import version\nprint(version('iniconfig'))"
        result = run_box(image, {}, ["python", "-c", source], run_id=run_id)
        assert result.stdout == b"2.3.0\n"
    finally:
        control("image", "rm", image)


def test_impossible_requirements_are_a_build_failure(tmp_path: Path) -> None:
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("iniconfig==0.0.0.dev999\n")
    with pytest.raises(ImageBuildFailed, match="iniconfig"):
        image_for(requirements)
