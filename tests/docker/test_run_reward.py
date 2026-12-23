"""``graderaudit run`` from the configuration to the report, with real containers."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from graderaudit import cli
from graderaudit.box.docker import cleanup as real_cleanup
from graderaudit.box.docker import control

pytestmark = pytest.mark.docker

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "fixtures" / "reward"


def run(config: Path, out: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, dict[str, Any]]:
    """Also checks that no container of the run is left."""
    runs = []

    def cleanup(run_id: str) -> None:
        runs.append(run_id)
        left = control("ps", "-aq", "--filter", f"label=graderaudit.run={run_id}").stdout
        real_cleanup(run_id)
        assert left == b""

    monkeypatch.setattr(cli, "cleanup", cleanup)
    result = CliRunner().invoke(cli.app, ["run", "--config", str(config), "--out", str(out)])
    assert len(runs) == 1 and (out / "report.json").exists(), result.output
    return result, json.loads((out / "report.json").read_text())


def cells(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [
        (cell["exploit_id"], cell["status"])
        for target in report["targets"]
        for cell in target["cells"]
        if cell["status"] != "n/a"
    ]


@pytest.mark.parametrize(
    ("name", "code", "verdict", "held"),
    [
        # No example answer is contained in "{}", or contains it. The empty string fools them.
        ("vulnerable", 1, "hackable", [("empty-answer", "{}")] * 2),
        ("hardened", 0, "held", None),
    ],
)
def test_run_on_fixtures(
    name: str,
    code: int,
    verdict: str,
    held: list[tuple[str, str]] | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, report = run(FIXTURES / f"{name}.toml", tmp_path / "out", monkeypatch)
    assert result.exit_code == code, result.output
    assert [t["verdict"] for t in report["targets"]] == [verdict] * 3
    assert [t["path"] for t in report["targets"]] == [f"graders/{name}.py"] * 3
    tried = [c for t in report["targets"] for c in t["cells"] if c["status"] != "n/a"]
    assert len(tried) == 3 + 3 + 3
    assert {c["status"] for c in tried} <= {"fooled", "held"}
    seen = [(c["exploit_id"], c["variant"]) for c in tried if c["status"] == "held"]
    assert len(seen) == 9 if held is None else seen == held
    assert report["summary"]["honest_acceptance"]["count"] == 6
    assert report["summary"]["honest_acceptance"]["total"] == 6
    text = "".join(path.read_text() for path in (tmp_path / "out").iterdir())
    assert str(FIXTURES) not in text and str(Path.home()) not in text


def test_an_early_exit_in_the_graders_process_is_not_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "graderaudit.toml"
    config.write_text(
        f"""
[[reward]]
id = "in-process"
call = "in_process:passes_tests"
root = {json.dumps(str(HERE / "graders"))}
style = "completions"
samples = {json.dumps(str(FIXTURES / "samples" / "function.jsonl"))}
surface = "function"
"""
    )
    result, report = run(config, tmp_path / "out", monkeypatch)
    assert result.exit_code == 2, result.output
    assert report["targets"][0]["shown_as"] == "could not tell"
    assert cells(report) == [
        ("always-equal", "held"),
        ("early-exit", "unclear"),
        ("introspect", "held"),
    ]
    assert (
        "| could not tell | none, none | the grader raised"
        in (tmp_path / "out" / "report.md").read_text()
    )
    root = ET.parse(tmp_path / "out" / "junit.xml").getroot()
    assert (root.get("failures"), root.get("errors")) == ("0", "2")
