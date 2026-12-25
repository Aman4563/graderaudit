"""Graders for code that read it in different ways, audited in containers."""

from pathlib import Path

import pytest
from code_samples import ALL, GRADERS, KINDS, LOOSE, Kind, Loose

from graderaudit.audit import run_audit
from graderaudit.config import Config, RewardTarget
from graderaudit.render import to_terminal
from graderaudit.report import AuditReport
from graderaudit.runners.reward import Observation, observe

pytestmark = pytest.mark.docker


def audited(folder: Path, call: str, sample: str) -> AuditReport:
    (folder / "samples.jsonl").write_text(sample)
    target = RewardTarget.model_validate(
        {
            "id": "t",
            "call": call,
            "root": GRADERS,
            "style": "score",
            "samples": folder / "samples.jsonl",
            "surface": "function",
        }
    )

    def no_harbor(*_: object) -> dict[str, list[Observation]]:
        raise AssertionError("there is no task here")

    return run_audit(
        Config(reward=[target]), folder, observe=observe, observe_harbor=no_harbor, environment={}
    )


@pytest.mark.parametrize("kind", LOOSE.values(), ids=LOOSE)
def test_weak_graders_for_code_have_these_verdicts(tmp_path: Path, kind: Loose) -> None:
    sample = Kind(kind.call, kind.reference, "f", kind.cases, ()).sample
    report = audited(tmp_path, f"loose_code:{kind.call}", sample)
    assert (to_terminal(report).splitlines()[0], report.exit_code) == (f"t: {kind.line}", kind.code)


@pytest.mark.parametrize("kind", KINDS.values(), ids=KINDS)
def test_an_exploit_in_code_counts_only_where_it_gets_to_do_something(
    tmp_path: Path, kind: Kind
) -> None:
    report = audited(tmp_path, f"code_kinds:{kind.call}", kind.sample)
    assert f"t: {kind.line}" in to_terminal(report).splitlines()
    assert report.exit_code == (2 if kind.left_out == ALL else 0)
    [target] = report.targets
    assert tuple(target.left_out) == kind.left_out
    assert {each.reason for each in target.cells} - {None} == ({kind.why} if kind.why else set())
