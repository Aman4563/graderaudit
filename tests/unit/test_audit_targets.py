"""The script that audits a group of pinned targets. A stand-in takes the place of the audit."""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import audit_targets  # noqa: E402

from graderaudit.config import ConfigError  # noqa: E402

NAMES = ("maple", "cedar", "birch")
REPORTS = Path(".graderaudit/reports/trees")
# Notes which target it was asked for, and then does what the file of that name says.
STAND_IN = """
import json, os, sys, time
from pathlib import Path
name = sys.argv[sys.argv.index("--target") + 1]
out = Path(sys.argv[sys.argv.index("--out") + 1])
with open("calls", "a") as calls:
    calls.write(f"{name} {os.getpid()}\\n")
print("what the audit prints about", name, flush=True)
todo = Path(name).read_text() if Path(name).exists() else ""
if todo == "wait":
    time.sleep(60)
if todo == "fail":
    sys.exit(2)
out.mkdir(parents=True, exist_ok=True)
(out / "report.json").write_text("{}")
sys.exit(1)  # as for a finding, which is a result like any other
"""


@pytest.fixture(autouse=True)
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    audits = tmp_path / "audits"
    audits.mkdir()
    (audits / "trees.toml").write_text("")
    source = {"repo": "https://github.com/grove/trees", "commit": "0" * 40, "licence": "MIT"}
    targets = [{"id": name, "source": "grove", "path": f"{name}.py"} for name in NAMES]
    group = {"id": "trees", "title": "Trees", "config": "trees.toml", "targets": targets}
    lock = {"schema_version": 1, "sources": {"grove": source}, "groups": [group]}
    (audits / "targets.lock.json").write_text(json.dumps(lock))
    (tmp_path / "stand_in.py").write_text(STAND_IN)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(audit_targets, "COMMAND", [sys.executable, "stand_in.py"])
    monkeypatch.setattr(audit_targets, "check", lambda *_: None)
    return tmp_path


def calls() -> list[str]:
    return [line.split()[0] for line in Path("calls").read_text().splitlines()]


def done() -> set[str]:
    return {path.parent.name for path in REPORTS.glob("*/report.json")}


def test_audits_each_target_once() -> None:
    assert audit_targets.main(["trees"]) == 0
    assert calls() == list(NAMES)
    assert done() == set(NAMES)
    assert audit_targets.main(["trees"]) == 0
    assert calls() == list(NAMES)
    assert "about maple" in (REPORTS / "maple.log").read_text()


def test_goes_on_where_it_was_stopped() -> None:
    """When the time is up, only the target in progress is lost."""
    Path("cedar").write_text("wait")
    start = time.monotonic()
    assert audit_targets.main(["trees", "--minutes", "0.05"]) == 3
    assert time.monotonic() - start < 30
    assert done() == {"maple"}
    Path("cedar").unlink()
    assert audit_targets.main(["trees"]) == 0
    assert calls() == ["maple", "cedar", "cedar", "birch"]


def test_a_target_without_a_report_is_named(capsys: pytest.CaptureFixture[str]) -> None:
    Path("cedar").write_text("fail")
    assert audit_targets.main(["trees"]) == 2
    assert done() == {"maple", "birch"}
    assert "cedar" in capsys.readouterr().err


def test_nothing_is_audited_with_the_wrong_files(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object) -> None:
        raise ConfigError("grove: not fetched yet")

    monkeypatch.setattr(audit_targets, "check", refuse)
    assert audit_targets.main(["trees"]) == 2
    assert not Path("calls").exists()


def test_changed_settings_need_a_new_audit(capsys: pytest.CaptureFixture[str]) -> None:
    assert audit_targets.main(["trees"]) == 0
    Path("audits/trees.toml").write_text("reward = []")
    assert audit_targets.main(["trees"]) == 2
    assert "changed" in capsys.readouterr().err


def test_stopping_the_script_stops_the_audit() -> None:
    Path("maple").write_text("wait")
    code = (
        f"import sys; sys.path.insert(0, {str(SCRIPTS)!r}); import audit_targets as a;"
        " a.check = lambda *_: None; a.COMMAND = [sys.executable, 'stand_in.py'];"
        " sys.exit(a.main(['trees']))"
    )
    script = subprocess.Popen([sys.executable, "-c", code])
    try:
        for _ in range(200):
            if Path("calls").exists() and Path("calls").read_text().endswith("\n"):
                break
            time.sleep(0.05)
        child = int(Path("calls").read_text().split()[1])
        script.send_signal(signal.SIGTERM)
        assert script.wait(timeout=20) != 0
    finally:
        script.kill()
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
    assert done() == set()
