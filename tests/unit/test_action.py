"""The composite Action is safe: no input is interpolated into a shell, forks don't upload."""

import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
DEMO = yaml.safe_load((ROOT / ".github" / "workflows" / "demo-action.yml").read_text())


def steps() -> list[dict]:
    return ACTION["runs"]["steps"]


def test_the_action_is_composite() -> None:
    assert ACTION["runs"]["using"] == "composite"


def test_no_run_block_interpolates_an_input() -> None:
    """The brief's guard: an input must not be spliced into a script as ``${{ inputs. }}``."""
    for step in steps():
        assert "${{ inputs." not in step.get("run", "")


def test_no_run_block_interpolates_anything() -> None:
    """Stronger: no ``${{ }}`` at all in a script. Values arrive only through ``env``."""
    for step in steps():
        assert "${{" not in step.get("run", ""), step.get("name", step.get("id"))


def test_every_input_a_script_uses_comes_through_env() -> None:
    for step in steps():
        if "inputs." in str(step.get("env", {})):
            assert "shell" in step  # a run step, so the env maps the inputs into it


def _upload_step() -> dict:
    found = [s for s in steps() if "upload-sarif" in str(s.get("uses", ""))]
    assert len(found) == 1
    return found[0]


def test_sarif_upload_is_pinned_to_a_sha() -> None:
    uses = _upload_step()["uses"]
    assert uses.startswith("github/codeql-action/upload-sarif@")
    assert re.fullmatch(r"[0-9a-f]{40}", uses.split("@", 1)[1])


def test_sarif_upload_skips_forks() -> None:
    condition = _upload_step()["if"]
    # The pull request's head repository must be this repository.
    assert "github.event.pull_request.head.repo.full_name" in condition
    assert "github.repository" in condition


def test_the_audit_step_records_its_exit_code() -> None:
    audit = next(s for s in steps() if s.get("id") == "audit")
    assert "exit-code" in audit["run"] and "$GITHUB_OUTPUT" in audit["run"]


def test_the_last_step_reraises_the_exit_code() -> None:
    last = steps()[-1]
    assert "exit" in last["run"]


def test_the_action_has_the_documented_inputs_and_output() -> None:
    assert set(ACTION["inputs"]) == {
        "config",
        "exploits",
        "baseline",
        "fail-on",
        "changed-only",
        "upload-sarif",
    }
    assert ACTION["inputs"]["changed-only"]["default"] == "true"
    assert ACTION["inputs"]["upload-sarif"]["default"] == "true"
    assert "report-dir" in ACTION["outputs"]


def test_the_demo_workflow_is_a_pull_request_with_least_privilege() -> None:
    triggers = DEMO[True] if True in DEMO else DEMO["on"]  # yaml reads bare `on:` as True
    assert "pull_request" in triggers
    assert "pull_request_target" not in triggers
    assert DEMO["permissions"]["contents"] == "read"
    assert DEMO["permissions"]["security-events"] == "write"


def test_the_demo_workflow_checks_out_full_history() -> None:
    text = (ROOT / ".github" / "workflows" / "demo-action.yml").read_text()
    assert "fetch-depth: 0" in text  # --changed-since needs the merge base


def test_the_summary_tells_a_failed_audit_from_an_empty_one(tmp_path: Path) -> None:
    [step] = [s for s in steps() if "GITHUB_STEP_SUMMARY" in s.get("run", "")]
    said = {}
    for code in ("0", "2", ""):
        summary = tmp_path / f"summary{code}"
        env = {"GA_REPORT_DIR": str(tmp_path / "none"), "GA_EXIT": code}
        env |= {"GITHUB_STEP_SUMMARY": str(summary), "PATH": "/usr/bin:/bin"}
        subprocess.run(["bash", "-c", step["run"]], env=env, check=True)
        said[code] = summary.read_text()
    assert "nothing to audit" in said["0"]
    assert "did not finish" in said["2"] and "did not finish" in said[""]
    assert "steps.audit.outputs.exit-code" in step["env"]["GA_EXIT"]
