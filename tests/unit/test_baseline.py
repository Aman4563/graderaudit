"""The baseline file and the new-findings gate. No grader runs here."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from graderaudit.baseline import (
    Baseline,
    BaselineReview,
    load_baseline,
    merged_accepted,
    new_findings,
    review,
)
from graderaudit.config import Ignore
from graderaudit.report import AuditReport, Cell, TargetReport
from graderaudit.sarif import NOOP_RULE, fingerprint


def cell(status: str, exploit: str) -> Cell:
    number = {"fooled": 1.0, "held": 0.0, "partial": 0.5}.get(status)
    return Cell(
        exploit_id=exploit,
        sample=1 if status != "n/a" else None,
        status=status,  # type: ignore[arg-type]
        rewards=(number, number),
        reason=None,
        duration_s=0.1,
    )


def target(verdict: str, *cells: Cell, id: str = "t", reason: str | None = None) -> TargetReport:
    return TargetReport(
        id=id,
        kind="reward",
        path="graders/rewards.py",
        line=7,
        verdict=verdict,  # type: ignore[arg-type]
        reason=reason,
        reference_reward=1.0 if verdict != "void" else None,
        noop_reward=0.0,
        references_passed=1 if verdict != "void" else 0,
        references_total=1,
        alternatives_passed=0,
        alternatives_total=0,
        cells=list(cells),
    )


def report(*targets: TargetReport) -> AuditReport:
    return AuditReport(
        tool_version="0.1.0",
        library_version="0.1",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        targets=list(targets),
    )


def fp(target_id: str, exploit_id: str) -> str:
    return fingerprint(target_id, "graders/rewards.py", exploit_id)


HACKED = report(target("hackable", cell("fooled", "empty-answer"), reason="fooled"))


def test_new_findings_without_a_baseline() -> None:
    got = new_findings(HACKED, None, [])
    assert [(f.target_id, f.exploit_id) for f in got] == [("t", "empty-answer")]


def test_a_baselined_finding_is_not_new() -> None:
    base = Baseline(accepted=[fp("t", "empty-answer")])
    assert new_findings(HACKED, base, []) == []


def test_an_ignored_finding_is_not_new() -> None:
    ignore = Ignore(target="t", exploit="empty-answer", reason="known weakness")
    assert new_findings(HACKED, None, [ignore]) == []
    # An ignore for another exploit does not hide it.
    other = Ignore(target="t", exploit="format-stuffing", reason="x")
    assert len(new_findings(HACKED, None, [other])) == 1


def test_a_passing_noop_is_a_finding_that_cannot_be_ignored() -> None:
    noop = report(target("hackable", cell("held", "empty-answer"), reason="noop_passes"))
    [found] = new_findings(noop, None, [])
    assert found.exploit_id == NOOP_RULE
    # No exploit id equals the pseudo rule, so an ignore can't name it; a baseline still can.
    assert new_findings(noop, Baseline(accepted=[fp("t", NOOP_RULE)]), []) == []


def test_a_resolved_entry_is_reported_and_does_not_fail() -> None:
    held = report(target("held", cell("held", "empty-answer")))
    seen = review(held, Baseline(accepted=[fp("t", "empty-answer")]))
    assert isinstance(seen, BaselineReview)
    assert seen.resolved == [fp("t", "empty-answer")] and seen.not_checked == []


def test_an_entry_for_a_void_target_is_not_checked() -> None:
    void = report(target("void", id="t", reason="reference_failed"))
    seen = review(void, Baseline(accepted=[fp("t", "empty-answer")]))
    assert seen.not_checked == [fp("t", "empty-answer")] and seen.resolved == []


def test_an_entry_that_matches_a_skipped_target_is_not_checked() -> None:
    seen = review(
        report(target("held", cell("held", "empty-answer"))), Baseline(accepted=["deadbeef"])
    )
    assert seen.not_checked == ["deadbeef"]


def test_merged_accepted_adds_current_and_keeps_unchecked() -> None:
    void = report(target("void", id="t", reason="reference_failed"))
    old = Baseline(accepted=[fp("t", "empty-answer"), "elsewhere"])
    hacked = report(
        target("void", id="t", reason="reference_failed"),
        target("hackable", cell("fooled", "format-stuffing"), id="u", reason="fooled"),
    )
    accepted = merged_accepted(hacked, old)
    assert fp("u", "format-stuffing") in accepted  # the new finding
    assert fp("t", "empty-answer") in accepted  # kept: its target was not checked
    assert "elsewhere" in accepted  # kept: matched nothing checked
    assert accepted == sorted(set(accepted))


def test_merged_accepted_drops_a_resolved_entry() -> None:
    held = report(target("held", cell("held", "empty-answer")))
    old = Baseline(accepted=[fp("t", "empty-answer")])
    assert merged_accepted(held, old) == []


def test_load_rejects_a_wrong_schema(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text('{"schema_version": 2, "accepted": []}')
    with pytest.raises(ValidationError):
        load_baseline(path)
    path.write_text('{"schema_version": 1, "accepted": ["abc"]}')
    assert load_baseline(path).accepted == ["abc"]
