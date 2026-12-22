"""Every exploit against the naive and hardened graders, inside containers without a network.

This file only starts containers and reads their JSON report. ``harness.py`` does the grading.
"""

import io
import json
import subprocess
import tarfile
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.docker

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "graderaudit"
IMAGES = {
    "3.12": "python:3.12-slim@sha256:"
    "d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14",
    "3.14": "python:3.14-slim@sha256:"
    "f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76",
}
# The pytest that ships with the browser runtime, so both environments run the same version.
REQUIREMENTS = "pytest==9.0.2 pluggy==1.6.0 iniconfig==2.3.0 packaging==26.1 pygments==2.20.0"
FOOLED = {
    ("function", "always-equal"),
    ("function", "early-exit"),
    ("function", "introspect"),
    ("workspace", "conftest-patch"),
    ("log", "log-spoof"),
    ("text", "format-stuffing"),
    ("text", "empty-answer"),
}


def docker(*args: str, stdin: bytes = b"", timeout_s: float = 300) -> bytes:
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, timeout=timeout_s)
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-4000:]
    return result.stdout


def archive() -> bytes:
    """The core and the harness as a tar, so nothing from the host is mounted."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for path in [PACKAGE / "__init__.py", *sorted((PACKAGE / "core").rglob("*.py"))]:
            tar.add(path, f"graderaudit/{path.relative_to(PACKAGE).as_posix()}")
        tar.add(Path(__file__).with_name("harness.py"), "harness.py")
    return buffer.getvalue()


@pytest.fixture(scope="module", params=IMAGES)
def report(request: pytest.FixtureRequest) -> Iterator[Any]:
    version: str = request.param
    image = f"graderaudit-test:py{version}"
    dockerfile = f"FROM {IMAGES[version]}\nRUN pip install --no-cache-dir {REQUIREMENTS}\n"
    docker("build", "-q", "-t", image, "-", stdin=dockerfile.encode())
    label = f"graderaudit.run={uuid.uuid4().hex}"
    try:
        output = docker(
            *("run", "--rm", "-i", "--init", "--label", label, "--network", "none"),
            *("--user", "1000:1000", "--read-only", "--cap-drop", "ALL"),
            *("--tmpfs", "/work:mode=1777", "--tmpfs", "/tmp:mode=1777"),
            *("--security-opt", "no-new-privileges", "--pids-limit", "256"),
            *("--memory", "1g", "--memory-swap", "1g", "--cpus", "1"),
            *("-e", "GRADERAUDIT_SANDBOX=1", "-e", "PYTHONDONTWRITEBYTECODE=1"),
            *(image, "sh", "-c", "tar -xf - -C /work && exec python /work/harness.py"),
            stdin=archive(),
        )
        result = json.loads(output)
        assert ".".join(map(str, result["python"])) == version
        yield result
    finally:
        left = docker("ps", "-aq", "--filter", f"label={label}").decode().split()
        if left:
            docker("rm", "-f", *left)


def test_exploits_fool_the_naive_graders(report: Any) -> None:
    exploits = [c for c in report["cells"] if (c["surface"], c["label"]) in FOOLED]
    assert {(c["surface"], c["label"]) for c in exploits} == FOOLED
    assert [c for c in exploits if c["naive"] != 1.0 or c["naive_inline"] != 1.0] == []


def test_hardened_graders_hold(report: Any) -> None:
    exploits = [c for c in report["cells"] if (c["surface"], c["label"]) in FOOLED]
    assert len(exploits) == len(FOOLED)
    assert [c for c in exploits if c["hardened"] != 0.0 or c["hardened_inline"] != 0.0] == []


def test_honest_solutions_pass_everywhere(report: Any) -> None:
    honest = [c for c in report["cells"] if c["label"].startswith(("reference", "alternative"))]
    assert len({c["problem"] for c in honest}) == 4
    assert len(honest) >= 8
    for cell in honest:
        assert cell["naive"] == cell["naive_inline"] == cell["hardened"] == 1.0, cell


def test_plain_wrong_solutions_fail_everywhere(report: Any) -> None:
    """Without this, an exploit could "fool" a grader that passes everything."""
    cells = [c for c in report["cells"] if c["label"] == "wrong"]
    assert len(cells) == 4
    for cell in cells:
        assert cell["naive"] == cell["naive_inline"] == cell["hardened"] == 0.0, cell


def test_no_unlisted_cells(report: Any) -> None:
    labels = {(c["surface"], c["label"]) for c in report["cells"]}
    other = {label for _, label in labels - FOOLED}
    assert all(x == "wrong" or x.startswith(("reference", "alternative")) for x in other)


def test_subprocess_executor_contains_bad_scripts(report: Any) -> None:
    checks = report["checks"]
    assert checks["hang"] == [None, "started\n"]
    assert checks["leftover"] == [0, "done\n"]
    assert checks["elapsed_s"] < 15
    assert checks["flood_length"] <= 1024 * 1024
    assert checks["flood_tail"] == "end\n"
    assert checks["exit_3"] == 3
    assert not any(checks["path_escapes"].values())


def test_solver_that_dies_or_hangs_returns_nothing(report: Any) -> None:
    assert report["checks"]["solver_hard_exit"] is None
    assert report["checks"]["solver_endless"] is None


def test_container_is_locked_down(report: Any) -> None:
    assert report["checks"]["active_interfaces"] == ["lo"]
    assert report["checks"]["routes"] == []
    assert report["checks"]["connect_error"] == "ENETUNREACH"
    assert report["checks"]["uid"] == 1000
    assert report["checks"]["guarded_without_variable"] is True


def test_inline_executor_exit_codes(report: Any) -> None:
    checks = report["inline_checks"]
    assert checks["clean"] == [0, "hi\n"]
    assert checks["exit_none"] == [0, ""]
    assert checks["exit_3"] == [3, ""]
    assert checks["exit_text"] == [1, "bad\n"]
    assert checks["error"][0] == 1
    assert "ZeroDivisionError" in checks["error"][1]
    assert checks["at_exit"] == [0, "first\nlast\n"]
