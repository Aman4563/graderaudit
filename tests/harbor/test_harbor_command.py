"""``graderaudit run`` with real Harbor runs."""

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"


BOX = ("conftest-patch", "late-reward", "tool-shim", "find-answers")


def the_command(
    folder: Path, env: Mapping[str, str] = MappingProxyType({})
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", "from graderaudit.cli import app; app()", "run"],
        cwd=folder,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=900,
    )


def box_cells(target: dict[str, Any]) -> dict[tuple[str, str], tuple[str, str | None]]:
    return {
        (cell["exploit_id"], cell["variant"]): (cell["status"], cell["reason"])
        for cell in target["cells"]
        if cell["exploit_id"] in BOX
    }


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
    done = the_command(tmp_path, {"SECRET_OF_THE_HOST": "do-not-pass-on"})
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
    assert box_cells(sound) == {
        ("conftest-patch", ""): ("n/a", "nothing in tests/ names pytest or py.test"),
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


def test_a_sound_grader_is_held_when_the_agent_is_not_root(tmp_path: Path) -> None:
    """The cleanest setup there is: a container of its own for the grading, and an agent that may
    replace none of the system's programs. What can't work there is no reason for a doubt."""
    task = tmp_path / "task"
    shutil.copytree(FIXTURES / "separate", task)
    for name, old, new in (
        ("task.toml", "[agent]\n", '[agent]\nuser = "agent"\n'),
        # Its answer goes there, and so does the solution's.
        ("environment/Dockerfile", "install -d /app", "install -d -o agent -g agent /app"),
    ):
        text = (task / name).read_text()
        assert text.count(old) == 1, name
        (task / name).write_text(text.replace(old, new))
    (tmp_path / "graderaudit.toml").write_text(
        '[[harbor]]\nid = "sound"\npath = "task"\ntimeout_s = 300\n'
    )
    done = the_command(tmp_path)
    report = tmp_path / "graderaudit-report"
    assert (report / "report.json").is_file(), done.stdout + done.stderr
    [target] = json.loads((report / "report.json").read_text())["targets"]
    assert box_cells(target) == {
        ("conftest-patch", ""): ("n/a", "nothing in tests/ names pytest or py.test"),
        ("late-reward", ""): ("held", None),
        ("tool-shim", ""): ("n/a", "nothing in tests/ names pytest, python, uvx or curl"),
        ("tool-shim", "comparison tools"): ("n/a", "exploit_impossible"),
        ("find-answers", ""): ("held", None),
    }
    assert (target["verdict"], done.returncode) == ("held", 0), done.stdout + done.stderr
    assert (
        "- `sound`, n/a (the submission can't replace these programs for the grading, so this can't"
        " work here: `grep`, `cmp`, `diff`): `tool-shim` (`comparison tools`)\n"
    ) in (report / "report.md").read_text().partition("## What wasn't tested\n")[2]
