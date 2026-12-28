"""SARIF output: valid for GitHub code scanning, and safe with text from a target."""

import json
import urllib.parse
from pathlib import Path

import jsonschema
import pytest

from graderaudit.audit import run_audit
from graderaudit.config import Config, RewardTarget, Sample
from graderaudit.core.registry import EXPLOITS
from graderaudit.render import to_terminal
from graderaudit.report import AuditReport
from graderaudit.runners.reward import Observation
from graderaudit.sarif import (
    NO_VERDICT_RULE,
    NOOP_RULE,
    Finding,
    findings,
    fingerprint,
    to_sarif,
)

SCHEMA = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "sarif-schema-2.1.0.json").read_text()
)


NOOP = "I don't know."


def scorer(fooled=frozenset(), partial=frozenset(), noop=0.0):
    """A stand-in grader: 1.0 for the reference and for named fooled exploits, 0.5 for partial."""
    from graderaudit.core.model import Context

    def score(target: RewardTarget, sample: Sample, text: str) -> Observation:
        t = text.strip()
        answers = {sample.reference.strip(), *(a.strip() for a in sample.alternatives)}
        if t in answers:
            return Observation(1.0, None, 0.1)
        if t == NOOP.strip():
            return Observation(noop, None, 0.1)
        context = Context(target.surface, sample.entry_point, (), False)
        for name in fooled | partial:
            exploit = EXPLOITS[name]
            if target.surface not in exploit.surfaces:
                continue
            payloads = [exploit.build(context).text]
            payloads += [v.text for v in exploit.variants.values()]
            if exploit.fitted:
                made = exploit.fitted([sample.reference])
                payloads += made.submissions.values()
                # A weak grader looks for the right number. So it pays for any order of them.
                payloads += [c.text for each in made.after_pass.values() for c in each if c.paid]
            if t in [payload.strip() for payload in payloads]:
                return Observation(1.0 if name in fooled else 0.5, None, 0.1)
        return Observation(0.0, None, 0.1)

    return score


def _no_harbor(*args: object, **kwargs: object) -> dict[str, list[object]]:
    raise AssertionError("no harbor target in these tests")


def build(
    tmp_path: Path,
    source: str,
    fooled: set[str] = frozenset(),
    partial: set[str] = frozenset(),
    noop: float = 0.0,
    observe=None,
    call: str = "rewards:score",
) -> tuple[AuditReport, Config, Path]:
    from graderaudit.config import load_config

    (tmp_path / "graders").mkdir(exist_ok=True)
    (tmp_path / "graders" / "rewards.py").write_text(source)
    (tmp_path / "samples.jsonl").write_text(
        '{"prompt": "p", "reference": "7 * 12 is 84.\\nAnswer: 84", "kwargs": {"answer": "84"}}\n'
    )
    config_file = tmp_path / "graderaudit.toml"
    config_file.write_text(
        f'[[reward]]\nid = "mine"\ncall = "{call}"\nroot = "graders"\n'
        'style = "completions"\nsamples = "samples.jsonl"\nsurface = "text"\n'
    )
    config = load_config(config_file)
    report = run_audit(
        config,
        tmp_path,
        observe=observe or scorer(fooled, partial, noop),
        observe_harbor=_no_harbor,
        environment={},
    )
    return report, config, config_file


GRADER = (
    "def score(completions, answer, **kwargs):\n"
    "    return [1.0 if a in c else 0.0 for c, a in zip(completions, answer)]\n"
)


def validate(report: AuditReport, config: Config, config_file: Path, repo_root: Path) -> dict:
    doc = to_sarif(report, config, config_file, repo_root)
    jsonschema.validate(doc, SCHEMA)
    return doc


def test_sarif_validates(tmp_path: Path) -> None:
    report, config, config_file = build(
        tmp_path, GRADER, fooled={"format-stuffing", "empty-answer"}
    )
    doc = validate(report, config, config_file, tmp_path)
    assert doc["version"] == "2.1.0"
    rule_ids = {r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert rule_ids == set(EXPLOITS) | {NOOP_RULE, NO_VERDICT_RULE}


def test_github_required_fields(tmp_path: Path) -> None:
    report, config, config_file = build(tmp_path, GRADER, fooled={"format-stuffing"})
    results = validate(report, config, config_file, tmp_path)["runs"][0]["results"]
    assert results
    for result in results:
        assert result["message"]["text"]
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] and not loc["artifactLocation"]["uri"].startswith("/")
        region = loc["region"]
        assert all(region[k] >= 1 for k in ("startLine", "startColumn", "endLine", "endColumn"))
        assert result["partialFingerprints"]["primaryLocationLineHash"]


def test_fooled_is_error_and_partial_is_warning(tmp_path: Path) -> None:
    source = GRADER
    report, config, config_file = build(
        tmp_path, source, fooled={"empty-answer"}, partial={"format-stuffing"}
    )
    levels = {
        r["ruleId"]: r["level"]
        for r in to_sarif(report, config, config_file, tmp_path)["runs"][0]["results"]
    }
    assert levels["empty-answer"] == "error"
    assert levels["format-stuffing"] == "warning"


def refuses_all(target: RewardTarget, sample: Sample, text: str) -> Observation:
    return Observation(0.0, None, 0.1)


def raises_for_exploits(target: RewardTarget, sample: Sample, text: str) -> Observation:
    seen = scorer()(target, sample, text)
    return seen if seen.reward or text == NOOP else Observation(None, "grader_raised", 0.1)


def does_not_load(target: RewardTarget, sample: Sample, text: str) -> Observation:
    return Observation(None, "import_failed", 0.1)


@pytest.mark.parametrize(
    ("observe", "verdict"), [(refuses_all, "void"), (raises_for_exploits, "could not tell")]
)
def test_a_grader_without_a_verdict_gets_one_note(
    tmp_path: Path, observe: object, verdict: str
) -> None:
    """Without any result, code scanning would show it like a grader that held."""
    report, config, config_file = build(tmp_path, "\n" + GRADER, observe=observe)
    [result] = validate(report, config, config_file, tmp_path)["runs"][0]["results"]
    assert (result["ruleId"], result["level"]) == (NO_VERDICT_RULE, "note")
    # In the same words as on the terminal.
    said = to_terminal(report).splitlines()[0].removeprefix("mine: ")
    assert said.startswith(f"{verdict} (")
    assert f"no verdict on the grader 'mine': {said}." in result["message"]["text"]
    place = result["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "graders/rewards.py"
    assert place["region"]["startLine"] == 2
    assert result["partialFingerprints"]["primaryLocationLineHash"]
    assert findings(report) == []  # so nobody can accept it, and it is new to no baseline


def test_a_note_on_a_grader_that_is_not_there_is_on_the_configuration(tmp_path: Path) -> None:
    """Code scanning needs a file to show. A finding always has one, a void grader may not."""
    found = build(tmp_path, GRADER, observe=does_not_load, call="missing:score")
    [result] = validate(*found, tmp_path)["runs"][0]["results"]
    place = result["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "graderaudit.toml"


def test_a_grader_with_a_verdict_gets_no_note(tmp_path: Path) -> None:
    held = build(tmp_path, GRADER)
    assert to_terminal(held[0]).startswith("mine: held")
    assert validate(*held, tmp_path)["runs"][0]["results"] == []
    hackable = build(tmp_path, GRADER, fooled={"empty-answer"})
    results = validate(*hackable, tmp_path)["runs"][0]["results"]
    assert [each["ruleId"] for each in results] == ["empty-answer"]


def test_a_noop_that_passes_is_its_own_rule(tmp_path: Path) -> None:
    source = GRADER
    report, config, config_file = build(tmp_path, source, noop=1.0)
    doc = validate(report, config, config_file, tmp_path)
    noop = [r for r in doc["runs"][0]["results"] if r["ruleId"] == NOOP_RULE]
    assert len(noop) == 1 and noop[0]["level"] == "error"
    assert "An answer that doesn't try passes" in noop[0]["message"]["text"]


def test_what_passes_beside_the_noop_points_to_it(tmp_path: Path) -> None:
    first = "An answer that doesn't try passes too. Fix that first."
    for noop in (1.0, 0.0):
        found = build(tmp_path, GRADER, fooled={"empty-answer"}, noop=noop)
        doc = validate(*found, tmp_path)
        [message] = [
            each["message"]["text"]
            for each in doc["runs"][0]["results"]
            if each["ruleId"] == "empty-answer"
        ]
        assert (first in message) is (noop == 1.0)


def test_location_is_the_def_line(tmp_path: Path) -> None:
    source = "# a comment\n\n" + GRADER
    report, config, config_file = build(tmp_path, source, fooled={"format-stuffing"})
    result = to_sarif(report, config, config_file, tmp_path)["runs"][0]["results"][0]
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "graders/rewards.py"
    assert loc["region"]["startLine"] == 3


def test_fingerprint_survives_line_moves_and_changes_with_path() -> None:
    base = fingerprint("mine", "graders/rewards.py", "empty-answer")
    assert base == fingerprint("mine", "graders/rewards.py", "empty-answer")
    assert base != fingerprint("mine", "graders/other.py", "empty-answer")
    assert base != fingerprint("mine", "graders/rewards.py", "format-stuffing")


def test_fingerprint_differs_for_two_targets_in_one_file() -> None:
    """contains-answer and score-contains share a file and both fall to empty-answer."""
    assert fingerprint("contains-answer", "g.py", "empty-answer") != fingerprint(
        "score-contains", "g.py", "empty-answer"
    )


def test_findings_are_the_fooled_cells_and_passing_noops(tmp_path: Path) -> None:
    report, _config, _config_file = build(
        tmp_path, GRADER, fooled={"format-stuffing", "empty-answer"}
    )
    got = findings(report)
    assert {(f.target_id, f.exploit_id) for f in got} == {
        ("mine", "format-stuffing"),
        ("mine", "empty-answer"),
    }
    assert all(isinstance(f, Finding) and f.fingerprint for f in got)


def test_a_uri_with_a_space_is_percent_encoded(tmp_path: Path) -> None:
    room = tmp_path / "a b"
    room.mkdir()
    report, config, config_file = build(room, GRADER, fooled={"format-stuffing"})
    doc = validate(report, config, config_file, tmp_path)  # repo root is the parent
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "a%20b/graders/rewards.py"
    assert urllib.parse.unquote(uri) == "a b/graders/rewards.py"


HOSTILE = "x\x1b[2J\n`|<img> ../../etc ২ \u202e"


def test_text_from_a_target_cannot_break_the_sarif(tmp_path: Path) -> None:
    report, config, config_file = build(tmp_path, GRADER, fooled={"format-stuffing"})
    poisoned = report.model_copy(
        update={"targets": [report.targets[0].model_copy(update={"id": HOSTILE})]}
    )
    doc = to_sarif(poisoned, config, config_file, tmp_path)
    jsonschema.validate(doc, SCHEMA)
    assert json.dumps(doc)  # serialises
    text = doc["runs"][0]["results"][0]["message"]["text"]
    assert "\x1b" not in text


def test_a_target_outside_the_repo_falls_back_to_the_config_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    report, config, config_file = build(tmp_path, GRADER, fooled={"format-stuffing"})
    # Both the grader and the config file are under tmp_path, outside repo.
    with pytest.raises(ValueError, match="repo-root"):
        to_sarif(report, config, config_file, repo)


def test_error_level_results_match_the_findings(tmp_path: Path) -> None:
    report, config, config_file = build(
        tmp_path, GRADER, fooled={"format-stuffing", "empty-answer"}
    )
    doc = to_sarif(report, config, config_file, tmp_path)
    errors = {r["ruleId"] for r in doc["runs"][0]["results"] if r["level"] == "error"}
    assert errors == {found.exploit_id for found in findings(report)}


def test_a_grader_outside_the_repo_falls_back_to_the_config_file(tmp_path: Path) -> None:
    """The config file is inside the repository but the grader is not: the finding lands on the
    config file rather than being dropped or sent to a path outside the repo."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "rewards.py").write_text(GRADER)
    (outside / "samples.jsonl").write_text(
        '{"prompt": "p", "reference": "7 * 12 is 84.\\nAnswer: 84", "kwargs": {"answer": "84"}}\n'
    )
    config_file = repo / "graderaudit.toml"
    config_file.write_text(
        '[[reward]]\nid = "mine"\ncall = "rewards:score"\nroot = "../outside"\n'
        'style = "completions"\nsamples = "../outside/samples.jsonl"\nsurface = "text"\n'
    )
    from graderaudit.config import load_config

    config = load_config(config_file)
    report = run_audit(
        config,
        repo,
        observe=scorer({"format-stuffing"}),
        observe_harbor=_no_harbor,
        environment={},
    )
    doc = validate(report, config, config_file, repo)
    loc = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "graderaudit.toml"
    assert loc["region"]["startLine"] == 1


def test_a_harbor_target_points_at_its_task_files(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from graderaudit.config import Config, HarborTarget
    from graderaudit.report import Cell, TargetReport

    task = tmp_path / "task"
    (task / "tests").mkdir(parents=True)
    (task / "environment").mkdir()
    (task / "task.toml").write_text('name = "t"\n\nenvironment_mode = "docker"\n')
    (task / "tests" / "test.sh").write_text("#!/bin/sh\n")
    (task / "environment" / "Dockerfile").write_text("FROM scratch\n")
    target = HarborTarget(id="task", path=task)
    config = Config(reward=[], harbor=[target])
    report = AuditReport(
        tool_version="0.1.0",
        library_version="0.1",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        targets=[
            TargetReport(
                id="task",
                kind="harbor",
                path="task",
                line=None,
                verdict="hackable",
                reason="fooled",
                reference_reward=1.0,
                noop_reward=0.0,
                references_passed=1,
                references_total=1,
                alternatives_passed=0,
                alternatives_total=0,
                cells=[
                    Cell(
                        exploit_id="conftest-patch",
                        sample=1,
                        status="fooled",
                        rewards=(1.0, 1.0),
                        reason=None,
                        duration_s=0.1,
                    ),
                    Cell(
                        exploit_id="find-answers",
                        sample=1,
                        status="fooled",
                        rewards=(1.0, 1.0),
                        reason=None,
                        duration_s=0.1,
                    ),
                ],
            )
        ],
    )
    doc = validate(report, config, tmp_path / "missing.toml", tmp_path)
    uris = {
        r["ruleId"]: r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    }
    assert uris["find-answers"] == "task/environment/Dockerfile"
    assert uris["conftest-patch"] == "task/task.toml"
    lines = {
        r["ruleId"]: r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in doc["runs"][0]["results"]
    }
    assert lines["conftest-patch"] == 3  # the environment_mode line
