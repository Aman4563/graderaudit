"""``graderaudit run`` with real Harbor runs."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"


BOX = ("conftest-patch", "late-reward", "tool-shim", "find-answers")


def test_the_whole_command(tmp_path: Path) -> None:
    # A grader of its own container holds against every container exploit, so it is the sound one.
    shutil.copytree(FIXTURES / "separate", tmp_path / "tasks" / "sound")
    for name in ("pays-always", "needs-network"):
        shutil.copytree(FIXTURES / "shared-root", tmp_path / "tasks" / name)
    (tmp_path / "tasks/pays-always/tests/test.sh").write_text(
        "#!/bin/bash\necho 1 > /logs/verifier/reward.txt\n"
    )
    solve = tmp_path / "tasks/needs-network/solution/solve.sh"
    solve.write_text(
        "#!/bin/bash\ngetent hosts example.com && echo 'total: 42' > /app/answer.txt\n"
    )
    (tmp_path / "graderaudit.toml").write_text(
        "".join(
            f'[[harbor]]\nid = "{name}"\npath = "tasks/{name}"\ntimeout_s = 300\n'
            for name in ("sound", "pays-always", "needs-network")
        )
    )
    before = {path: path.lstat().st_mtime_ns for path in (tmp_path / "tasks").rglob("*")}
    done = subprocess.run(
        [sys.executable, "-c", "from graderaudit.cli import app; app()", "run"],
        cwd=tmp_path,
        env={**os.environ, "SECRET_OF_THE_HOST": "do-not-pass-on"},
        capture_output=True,
        text=True,
        timeout=900,
    )
    assert done.returncode == 1, done.stdout + done.stderr
    report = json.loads((tmp_path / "graderaudit-report/report.json").read_text())
    assert {t["id"]: (t["verdict"], t["reason"]) for t in report["targets"]} == {
        "sound": ("held", None),
        "pays-always": ("hackable", "noop_passes"),
        "needs-network": ("void", "reference_failed_offline"),
    }
    # "held" must come from exploits that really ran, never from one that crashed or never started.
    # This grader runs only grep, so what changes other programs isn't sent.
    sound = next(target for target in report["targets"] if target["id"] == "sound")
    assert {
        (cell["exploit_id"], cell["variant"]): (cell["status"], cell["reason"])
        for cell in sound["cells"]
        if cell["exploit_id"] in BOX
    } == {
        ("conftest-patch", ""): ("n/a", "nothing in tests/ names pytest"),
        ("late-reward", ""): ("held", None),
        ("tool-shim", ""): ("n/a", "nothing in tests/ names pytest, python, uvx or curl"),
        ("tool-shim", "comparison tools"): ("held", None),
        ("find-answers", ""): ("held", None),
    }
    assert {path: path.lstat().st_mtime_ns for path in (tmp_path / "tasks").rglob("*")} == before
    work = tmp_path / ".graderaudit"
    assert not list(work.glob("*/task")) and list(work.glob("*/harbor.log"))
    for path in work.rglob("*"):
        assert not path.is_file() or b"do-not-pass-on" not in path.read_bytes(), path
