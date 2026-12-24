"""A baseline of accepted findings, and the gate that fails only on new ones."""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .config import Ignore
from .report import AuditReport
from .sarif import NOOP_RULE, Finding, findings, fingerprint


class Baseline(BaseModel):
    """Findings that were looked at and accepted. A new one still fails the run."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1] = 1
    accepted: list[str] = []
    """The fingerprints, as ``graderaudit baseline write`` produced them."""


@dataclass(frozen=True)
class BaselineReview:
    resolved: list[str]
    """Accepted findings that were checked again and no longer occur."""
    not_checked: list[str]
    """Accepted findings whose grader this run didn't reach a verdict on. Kept, not a pass."""


def new_findings(
    report: AuditReport, baseline: Baseline | None, ignores: Sequence[Ignore]
) -> list[Finding]:
    """The findings that aren't in the baseline and aren't ignored in the configuration."""
    accepted = set(baseline.accepted) if baseline else set()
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
    resolved: list[str] = []
    not_checked: list[str] = []
    for fingerprint_ in dict.fromkeys(baseline.accepted):
        if fingerprint_ in present:
            continue
        (resolved if fingerprint_ in checked else not_checked).append(fingerprint_)
    return BaselineReview(resolved, not_checked)


def merged_accepted(report: AuditReport, baseline: Baseline | None) -> list[str]:
    """Fingerprints for a fresh baseline: the current findings, plus accepted ones this run didn't
    check. A resolved finding is dropped; one for a skipped or void grader is kept."""
    present = {found.fingerprint for found in findings(report)}
    checked = _checked(report)
    kept = {fp for fp in (baseline.accepted if baseline else []) if fp not in checked}
    return sorted(present | kept)


def load_baseline(path: Path) -> Baseline:
    return Baseline.model_validate_json(path.read_text(encoding="utf-8"))


def dump_baseline(baseline: Baseline) -> str:
    return baseline.model_dump_json(indent=2) + "\n"


def _checked(report: AuditReport) -> set[str]:
    """Fingerprints we would have seen as findings if they were still there. A grader that held or
    was hackable was checked; a void, unclear, flaky or not-run one was not."""
    out: set[str] = set()
    for target in report.targets:
        if target.verdict not in ("hackable", "held"):
            continue
        out.add(fingerprint(target.id, target.path, NOOP_RULE))
        for cell in target.cells:
            if cell.status in ("fooled", "held", "partial"):
                out.add(fingerprint(target.id, target.path, cell.exploit_id))
    return out
