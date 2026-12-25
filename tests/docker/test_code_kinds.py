"""Graders for code that read it in different ways, audited in containers."""

from pathlib import Path

import pytest
from code_samples import ALL, GRADERS, KINDS, Kind

from graderaudit.audit import run_audit
from graderaudit.config import Config, RewardTarget
from graderaudit.render import to_terminal
from graderaudit.runners.reward import Observation, observe

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("kind", KINDS.values(), ids=KINDS)
def test_an_exploit_in_code_counts_only_where_it_gets_to_do_something(
    tmp_path: Path, kind: Kind
) -> None:
    (tmp_path / "samples.jsonl").write_text(kind.sample)
    target = RewardTarget.model_validate(
        {
            "id": "t",
            "call": f"code_kinds:{kind.call}",
            "root": GRADERS,
            "style": "score",
            "samples": tmp_path / "samples.jsonl",
            "surface": "function",
        }
    )

    def no_harbor(*_: object) -> dict[str, list[Observation]]:
        raise AssertionError("there is no task here")

    report = run_audit(
        Config(reward=[target]), tmp_path, observe=observe, observe_harbor=no_harbor, environment={}
    )
    assert f"t: {kind.line}" in to_terminal(report).splitlines()
    assert report.exit_code == (2 if kind.left_out == ALL else 0)
    [audited] = report.targets
    assert tuple(audited.left_out) == kind.left_out
    assert {each.reason for each in audited.cells} - {None} == ({kind.why} if kind.why else set())
