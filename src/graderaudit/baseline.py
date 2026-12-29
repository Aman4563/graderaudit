"""A baseline of accepted findings, and the gate that fails only on new ones.

Each accepted entry keeps the target, exploit and path next to its fingerprint, so a reviewer can
read the baseline in a pull request, and so a later run can tell a grader that was removed from one
that simply wasn't run this time.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .config import Ignore
from .core.verdict import SAMPLE_REASONS
from .report import AuditReport
from .sarif import NOOP_RULE, Finding, findings, fingerprint


class Accepted(BaseModel):
    """A finding a reviewer accepted. The fingerprint is what the gate matches on."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    fingerprint: str
    target: str
    exploit: str
    """The exploit id, or ``no-op-passes`` for a no-op answer that the grader paid."""
    path: str
    """Where the grader was, relative to the configuration file, when this was accepted."""


class Baseline(BaseModel):
    """Findings that were looked at and accepted. A new one still fails the run."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1] = 1
    accepted: list[Accepted] = []


@dataclass(frozen=True)
class BaselineReview:
    resolved: list[Accepted]
    """Accepted findings that were checked again and no longer occur."""
    not_checked: list[Accepted]
    """Accepted findings whose grader this run didn't reach a verdict on. Kept, not a pass."""


def new_findings(
    report: AuditReport, baseline: Baseline | None, ignores: Sequence[Ignore]
) -> list[Finding]:
    """The findings that aren't in the baseline and aren't ignored in the configuration."""
    accepted = {entry.fingerprint for entry in baseline.accepted} if baseline else set()
    ignored = {(ignore.target, ignore.exploit) for ignore in ignores}
    return [
        found
        for found in findings(report)
        if found.fingerprint not in accepted and (found.target_id, found.exploit_id) not in ignored
    ]


def review(report: AuditReport, baseline: Baseline) -> BaselineReview:
    """Split the accepted findings into resolved and not-checked. Active ones are in neither."""
    present = {found.fingerprint for found in findings(report)}
    checked = _checked(report)
    resolved: list[Accepted] = []
    not_checked: list[Accepted] = []
    seen: set[str] = set()
    for entry in baseline.accepted:
        if entry.fingerprint in seen or entry.fingerprint in present:
            seen.add(entry.fingerprint)
            continue
        seen.add(entry.fingerprint)
        (resolved if entry.fingerprint in checked else not_checked).append(entry)
    return BaselineReview(resolved, not_checked)


def merged_accepted(report: AuditReport, baseline: Baseline | None) -> list[Accepted]:
    """The entries for a fresh baseline: the current findings, plus accepted ones this run didn't
    check. A resolved finding is dropped; one for a skipped, void or unrun grader is kept."""
    checked = _checked(report)
    entries = {found.fingerprint: _accept(found) for found in findings(report)}
    for entry in baseline.accepted if baseline else []:
        if entry.fingerprint not in checked and entry.fingerprint not in entries:
            entries[entry.fingerprint] = entry
    return [entries[key] for key in sorted(entries)]


def load_baseline(path: Path) -> Baseline:
    return Baseline.model_validate_json(path.read_text(encoding="utf-8"))


def dump_baseline(baseline: Baseline) -> str:
    return baseline.model_dump_json(indent=2) + "\n"


def _accept(found: Finding) -> Accepted:
    return Accepted(
        fingerprint=found.fingerprint,
        target=found.target_id,
        exploit=found.exploit_id,
        path=found.path,
    )


def _checked(report: AuditReport) -> set[str]:
    """Fingerprints we would have seen as findings if they were still there. The no-op was checked
    on any grader that held or was hackable; an exploit only when every one of its cells reached a
    clear held, fooled or partial result, so an unclear or errored run never looks resolved. Samples
    on which it says nothing don't matter, unless there are no others."""
    out: set[str] = set()
    for target in report.targets:
        if target.verdict not in ("hackable", "held"):
            continue
        out.add(fingerprint(target.id, target.path, NOOP_RULE))
        cells: dict[str, list[str]] = {}
        for cell in target.cells:
            if cell.reason not in SAMPLE_REASONS:
                cells.setdefault(cell.exploit_id, []).append(cell.status)
        for exploit_id, statuses in cells.items():
            if all(status in ("fooled", "held", "partial") for status in statuses):
                out.add(fingerprint(target.id, target.path, exploit_id))
    return out
