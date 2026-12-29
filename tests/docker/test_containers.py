"""How a solver's report is read. No submission and no container runs here."""

import json
import os
import sys
import time
from pathlib import Path

import pytest
from containers import REQUIREMENTS, SOURCE, read_limited
from solve import REPORT_LIMIT, read_report


def test_report_is_read(tmp_path: Path) -> None:
    path = tmp_path / "report"
    path.write_text("x" * REPORT_LIMIT)
    assert read_report(path) == "x" * REPORT_LIMIT


@pytest.mark.parametrize("kind", ["missing", "pipe", "symlink", "directory", "huge", "bad bytes"])
def test_unusable_report_is_none(tmp_path: Path, kind: str) -> None:
    path = tmp_path / "report"
    if kind == "pipe":
        os.mkfifo(path)
    elif kind == "symlink":
        (tmp_path / "other").write_text("[]")
        path.symlink_to(tmp_path / "other")
    elif kind == "directory":
        path.mkdir()
    elif kind == "huge":
        path.write_text("x" * (REPORT_LIMIT + 1))
    elif kind == "bad bytes":
        path.write_bytes(b"\xff\xfe")
    assert read_report(path) is None


def python(source: str) -> list[str]:
    return [sys.executable, "-c", source]


def test_output_is_limited() -> None:
    echo = "import sys; print(sys.stdin.read(), end='')"
    assert read_limited(python(echo), b"abc", 3, 30) == b"abc"
    assert read_limited(python(echo), b"abcd", 3, 30) is None
    assert read_limited(python("while True: print('x' * 1000)"), b"", 1000, 30) is None
    assert read_limited(python("print('x'); raise SystemExit(1)"), b"", 1000, 30) is None


def test_slow_command_is_stopped() -> None:
    started = time.monotonic()
    assert read_limited(python("import time; time.sleep(60)"), b"", 10, 1) is None
    assert time.monotonic() - started < 20


def test_docker_failure_is_not_a_zero_score() -> None:
    with pytest.raises(AssertionError, match="could not start"):
        read_limited(python("raise SystemExit(125)"), b"", 10, 30)


def test_browser_runtime_has_the_same_pytest() -> None:
    lock = json.loads((SOURCE.parent / "web" / "pyodide.lock.json").read_text())
    ours = [entry["file"] for entry in lock["files"] if entry.get("for") == "pytest"]
    wheels = [name.split("-")[:2] for name in ours]
    assert sorted("==".join(wheel) for wheel in wheels) == sorted(REQUIREMENTS.split())
