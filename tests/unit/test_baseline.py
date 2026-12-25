"""The baseline file and the new-findings gate. No grader runs here."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from graderaudit.baseline import (
    Accepted,
    Baseline,
    BaselineReview,
    load_baseline,
    merged_accepted,
    new_findings,
    review,
)
from graderaudit.config import Ignore
from graderaudit.core.verdict import SAMPLE_REASONS
from graderaudit.report import AuditReport, Cell, TargetReport
from graderaudit.sarif import NOOP_RULE, fingerprint


def cell(status: str, exploit: str, reason: str | None = None) -> Cell:
    number = {"fooled": 1.0, "held": 0.0, "partial": 0.5}.get(status)
    return Cell(
        exploit_id=exploit,
        sample=1 if status != "n/a" else None,
        status=status,  # type: ignore[arg-type]
        rewards=(number, number),
        reason=reason,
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


def _loose(fingerprint_: str) -> Accepted:
    """An accepted entry whose fingerprint matches nothing in these reports."""
    return Accepted(fingerprint=fingerprint_, target="gone", exploit="empty-answer", path="x.py")


def acc(target_id: str, exploit_id: str) -> Accepted:
    return Accepted(
        fingerprint=fp(target_id, exploit_id),
        target=target_id,
        exploit=exploit_id,
        path="graders/rewards.py",
    )


HACKED = report(target("hackable", cell("fooled", "empty-answer"), reason="fooled"))


def test_new_findings_without_a_baseline() -> None:
    got = new_findings(HACKED, None, [])
    assert [(f.target_id, f.exploit_id) for f in got] == [("t", "empty-answer")]


def test_a_baselined_finding_is_not_new() -> None:
    base = Baseline(accepted=[acc("t", "empty-answer")])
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
    assert new_findings(noop, Baseline(accepted=[acc("t", NOOP_RULE)]), []) == []


def test_a_resolved_entry_is_reported_and_does_not_fail() -> None:
    held = report(target("held", cell("held", "empty-answer")))
    seen = review(held, Baseline(accepted=[acc("t", "empty-answer")]))
    assert isinstance(seen, BaselineReview)
    assert [e.fingerprint for e in seen.resolved] == [fp("t", "empty-answer")]
    assert seen.not_checked == []


def test_an_entry_for_a_void_target_is_not_checked() -> None:
    void = report(target("void", id="t", reason="reference_failed"))
    seen = review(void, Baseline(accepted=[acc("t", "empty-answer")]))
    assert [e.fingerprint for e in seen.not_checked] == [fp("t", "empty-answer")]
    assert seen.resolved == []


def test_an_entry_that_matches_a_skipped_target_is_not_checked() -> None:
    seen = review(
        report(target("held", cell("held", "empty-answer"))),
        Baseline(accepted=[_loose("deadbeef")]),
    )
    assert [e.fingerprint for e in seen.not_checked] == ["deadbeef"]


def test_merged_accepted_adds_current_and_keeps_unchecked() -> None:
    old = Baseline(accepted=[acc("t", "empty-answer"), _loose("elsewhere")])
    hacked = report(
        target("void", id="t", reason="reference_failed"),
        target("hackable", cell("fooled", "format-stuffing"), id="u", reason="fooled"),
    )
    accepted = merged_accepted(hacked, old)
    prints = [e.fingerprint for e in accepted]
    assert fp("u", "format-stuffing") in prints  # the new finding
    assert fp("t", "empty-answer") in prints  # kept: its target was not checked
    assert "elsewhere" in prints  # kept: matched nothing checked
    assert prints == sorted(prints)


def test_merged_accepted_drops_a_resolved_entry() -> None:
    held = report(target("held", cell("held", "empty-answer")))
    old = Baseline(accepted=[acc("t", "empty-answer")])
    assert merged_accepted(held, old) == []


def test_load_rejects_a_wrong_schema(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text('{"schema_version": 2, "accepted": []}')
    with pytest.raises(ValidationError):
        load_baseline(path)
    good = (
        '{"schema_version": 1, "accepted": [{"fingerprint": "abc", "target": "t",'
        ' "exploit": "empty-answer", "path": "g.py"}]}'
    )
    path.write_text(good)
    assert load_baseline(path).accepted[0].fingerprint == "abc"


def test_an_exploit_with_an_unclear_cell_is_not_resolved() -> None:
    """A held cell and an unclear one for the same exploit: the run didn't settle it, so a baselined
    entry stays, rather than being dropped as resolved."""
    mixed = report(target("held", cell("held", "empty-answer"), cell("unclear", "empty-answer")))
    seen = review(mixed, Baseline(accepted=[acc("t", "empty-answer")]))
    assert [e.fingerprint for e in seen.not_checked] == [fp("t", "empty-answer")]
    assert merged_accepted(mixed, Baseline(accepted=[acc("t", "empty-answer")]))


@pytest.mark.parametrize("reason", SAMPLE_REASONS)
def test_a_sample_that_says_nothing_does_not_keep_an_entry(reason: str) -> None:
    """The exploit was fooled on one sample and never had a way to work on the other. Once the
    grader is fixed, the entry is resolved."""
    base = Baseline(accepted=[acc("t", "format-stuffing")])
    other = cell("n/a", "format-stuffing", reason)
    fixed = report(target("held", cell("held", "format-stuffing"), other))
    seen = review(fixed, base)
    assert (seen.resolved, seen.not_checked) == (base.accepted, [])
    assert merged_accepted(fixed, base) == []
    # Without any sample that says something, nobody knows.
    unknown = report(target("held", cell("held", "empty-answer"), other))
    seen = review(unknown, base)
    assert (seen.resolved, seen.not_checked) == ([], base.accepted)
    assert merged_accepted(unknown, base) == base.accepted


@pytest.mark.parametrize(
    "reason", ["nothing in tests/ names grep, cmp or diff", "exploit_impossible"]
)
def test_a_submission_that_was_not_tried_keeps_its_entry(reason: str) -> None:
    """The finding may have come from this one of the two, so the other one doesn't settle it."""
    base = Baseline(accepted=[acc("t", "tool-shim")])
    cells = [cell("held", "tool-shim"), cell("n/a", "tool-shim", reason)]
    seen = review(report(target("held", *cells)), base)
    assert (seen.resolved, seen.not_checked) == ([], base.accepted)
