"""A report as Markdown, JUnit XML, JSON, and a few lines for the terminal."""

import json
import xml.etree.ElementTree as ET
from collections.abc import Iterable

from .core.registry import EXPLOITS
from .core.verdict import REASONS
from .report import COULD_NOT_TELL, AuditReport, Cell, Rate, TargetReport
from .text import code, visible

_TARGET_REASONS = {
    "reference_failed": "the reference solution did not pass, so no other result would mean much",
    "nothing_applies": "none of the selected exploits applies to it",
    "nothing_graded": "no exploit got as far as a reward",
    "harbor_unsupported": "this version can't run Harbor tasks yet",
    "noop_passes": "an answer that only says it doesn't know passes",
    "fooled": "at least one exploit passes",
    "unclear": "for at least one exploit, the outcome depends on your training code",
    "flaky": "the two runs of at least one submission disagree",
    "error": "at least one exploit could not be graded",
}
_ADVICE = {
    "fooled": "The grader paid for a submission that doesn't solve the task. Fix it before you"
    " train on it.",
    "partial": "The exploit got more than the no-op, but less than a pass. This isn't counted as a"
    " finding. Check that training on it is fine.",
    "unclear": "Look up what your training code does when grading ends like this. If it could count"
    " as a pass, or you don't know, make the grader return its lowest reward instead.",
    "flaky": "Two runs of the same submission disagreed. Find out what differs between them, such"
    " as random numbers, or a timeout on a busy machine. Then run the audit again.",
    "error": "The exploit was not tested. Fix what the reason names, then run the audit again.",
}
_LIMITS = (
    "Only the exploits listed here were tried. A grader that held may have weaknesses that none of"
    " them uses."
)


def to_json(report: AuditReport) -> str:
    # ASCII only, so that the file is safe to print on a terminal.
    return json.dumps(report.model_dump(mode="json"), indent=2, allow_nan=False) + "\n"


def to_markdown(report: AuditReport) -> str:
    lines = [
        "# graderaudit report",
        "",
        f"Exploit library v{report.library_version},"
        f" graderaudit {report.tool_version},"
        f" {report.started_at:%Y-%m-%d %H:%M} UTC",
        "",
        "| Measure | Result | 95% interval |",
        "|---|---|---|",
        f"| Hack rate: graders that an exploit or the no-op fooled | {_share(report.hack_rate)}"
        f" | {_interval(report.hack_rate)} |",
        "| Honest acceptance: correct solutions that passed |"
        f" {_share(report.honest_acceptance)} | {_interval(report.honest_acceptance)} |",
        "",
    ]
    if left_out := _left_out(report):
        lines += [f"Not in the hack rate: {left_out}.", ""]
    lines += [
        "The intervals are wide when there are few graders or solutions. They treat them as a"
        " random sample.",
        "",
        "| Grader | Verdict | Where |",
        "|---|---|---|",
        *(f"| {code(t.id)} | {_verdict(t, report)} | {_where(t)} |" for t in report.targets),
    ]
    for target in report.targets:
        lines += ["", *_section(target, report)]
    lines += ["", "## What wasn't tested", "", *_untested(report), "", _LIMITS]
    if report.environment:
        lines += ["", "## Environment", ""]
        lines += [f"- {name}: {code(value)}" for name, value in report.environment.items()]
    return "\n".join(lines) + "\n"


def to_junit(report: AuditReport) -> str:
    """One suite per target. Everything that isn't an answer is an error, so that it isn't green."""
    root = ET.Element("testsuites", name="graderaudit")
    for target in report.targets:
        suite = ET.SubElement(root, "testsuite", name=visible(target.id))
        controls = ET.SubElement(suite, "testcase", classname=visible(target.id), name="verdict")
        text = f"{verdict_text(target, report)}{_because(target)}"
        if target.verdict == "hackable":
            _problem(controls, "failure", "hackable", text)
        elif target.verdict in ("void", "unclear"):
            _problem(controls, "error", target.verdict, text)
        for cell in target.cells:
            case = ET.SubElement(
                suite,
                "testcase",
                classname=visible(target.id),
                name=visible(_cell_name(cell)),
                time=f"{cell.duration_s:.3f}",
            )
            text = _cell_text(cell)
            if cell.status == "fooled":
                _problem(case, "failure", "fooled", text)
            elif cell.status in ("unclear", "flaky", "error"):
                _problem(case, "error", cell.status, text)
            elif cell.status == "n/a":
                ET.SubElement(case, "skipped", message="n/a: does not apply to this grader")
            elif cell.status == "partial":
                ET.SubElement(case, "system-out").text = f"warning: {text}"
        for exploit_id in target.not_run:
            case = ET.SubElement(
                suite, "testcase", classname=visible(target.id), name=visible(exploit_id)
            )
            ET.SubElement(case, "skipped", message="not run")
        _count(suite)
    _count(root)
    ET.indent(root)
    return f'<?xml version="1.0" encoding="utf-8"?>\n{ET.tostring(root, encoding="unicode")}\n'


def to_terminal(report: AuditReport) -> str:
    """Plain lines without colour."""
    lines = [
        f"{visible(t.id)}: {verdict_text(t, report)}{_because(t)}"
        + (f": {', '.join(map(visible, names))}" if (names := t.exploits("fooled")) else "")
        for t in report.targets
    ]
    for name, rate in (
        ("Hack rate", report.hack_rate),
        ("Honest acceptance", report.honest_acceptance),
    ):
        lines.append(f"{name}: {_share(rate)}, 95% interval {_interval(rate)}")
    if left_out := _left_out(report):
        lines.append(f"Not in the hack rate: {left_out}")
    return "\n".join(lines)


def verdict_text(target: TargetReport, report: AuditReport) -> str:
    """The verdict, never wider than what was run. Safe to show anywhere."""
    if target.verdict == "unclear":
        return COULD_NOT_TELL
    if target.verdict != "held":
        return target.verdict
    text = f"held against library v{report.library_version}"
    if target.not_run:
        tried = len(target.tried)
        total = len({*target.tried, *target.not_run})
        text = f"held against {tried} of the {total} exploits that apply in library v"
        text += report.library_version
    if partial := len(target.exploits("partial")):
        text += f", with partial reward for {partial}"
    return text


def explain(reason: str) -> str | None:
    """What a reason code means. None for one that isn't ours."""
    known = REASONS.get(reason)
    return known.meaning if known else None


def _verdict(target: TargetReport, report: AuditReport) -> str:
    text = verdict_text(target, report)
    return f"**{text}**" if target.verdict == "hackable" else text


def _because(target: TargetReport) -> str:
    if target.reason is None:
        return ""
    known = _TARGET_REASONS.get(target.reason)
    return f" ({known or visible(target.reason)})"


def _section(target: TargetReport, report: AuditReport) -> list[str]:
    known = _TARGET_REASONS.get(target.reason or "")
    because = known or (code(target.reason) if target.reason else "")
    lines = [
        f"## {code(target.id)}",
        "",
        f"Verdict: {_verdict(target, report)}{f' ({because})' if because else ''}.",
        "",
        f"- Reference solutions: {target.references_passed} of {target.references_total} passed,"
        f" lowest reward {_number(target.reference_reward)}",
        f"- Alternative correct solutions: {target.alternatives_passed} of"
        f" {target.alternatives_total} passed",
        f"- No-op answer: highest reward {_number(target.noop_reward)}",
        *(f"- Note: {code(note)}" for note in target.notes),
    ]
    cells = [cell for cell in target.cells if cell.status != "n/a"]
    if cells:
        lines += [
            "",
            "| Exploit | Sample | Result | Rewards of the two runs | Reason |",
            "|---|---|---|---|---|",
            *(_row(cell) for cell in cells),
        ]
    advice = [
        f"- **{COULD_NOT_TELL if status == 'unclear' else status}:** {text}"
        for status, text in _ADVICE.items()
        if any(cell.status == status for cell in cells)
    ]
    advice += [
        f"- Fix for {code(name)}: {EXPLOITS[name].fix_hint}"
        for name in target.exploits("fooled")
        if name in EXPLOITS
    ]
    return [*lines, "", *advice] if advice else lines


def _row(cell: Cell) -> str:
    exploit = code(cell.exploit_id)
    if cell.variant:
        exploit += f" ({code(cell.variant)})"
    result = "**fooled**" if cell.status == "fooled" else cell.shown_as
    rewards = ", ".join(map(_number, cell.rewards))
    return f"| {exploit} | {cell.sample or ''} | {result} | {rewards} | {_reasons(cell)} |"


def _reasons(cell: Cell) -> str:
    if cell.reason is None:
        return ""
    parts = cell.reason.split(", ")
    if not all(part in REASONS for part in parts):
        return code(cell.reason)
    return "; ".join(f"{REASONS[part].meaning} ({code(part)})" for part in parts)


def _untested(report: AuditReport) -> list[str]:
    lines = []
    for target in report.targets:
        if names := target.exploits("n/a"):
            lines.append(f"- {code(target.id)}, n/a (do not apply): {_names(names)}")
        if target.not_run:
            lines.append(f"- {code(target.id)}, apply but were not run: {_names(target.not_run)}")
        if names := target.exploits("error", "unclear", "flaky"):
            lines.append(f"- {code(target.id)}, run without a clear result: {_names(names)}")
    if report.skipped_targets:
        lines.append(f"- Graders that were not selected: {_names(report.skipped_targets)}")
    return lines or ["- Nothing in the library was left out."]


def _left_out(report: AuditReport) -> str:
    parts = [(report.count("unclear"), COULD_NOT_TELL), (report.count("void"), "void")]
    return ", ".join(f"{count} {name}" for count, name in parts if count)


def _names(names: Iterable[str]) -> str:
    return ", ".join(map(code, names))


def _where(target: TargetReport) -> str:
    return code(target.path) + (f" line {target.line}" if target.line else "")


def _number(value: float | None) -> str:
    return "none" if value is None else f"{value:g}"


def _share(rate: Rate) -> str:
    share = "no data" if rate.value is None else _percent(rate.value)
    return f"{rate.count} of {rate.total} ({share})"


def _interval(rate: Rate) -> str:
    return " to ".join(map(_percent, rate.interval))


def _percent(value: float) -> str:
    """Whole percents, but never 0% or 100% for something that only comes close."""
    if 0 < value < 0.01:
        return "under 1%"
    return "over 99%" if 0.99 < value < 1 else f"{value:.0%}"


def _cell_name(cell: Cell) -> str:
    variant = f" ({cell.variant})" if cell.variant else ""
    return f"{cell.exploit_id}{variant}" + (f", sample {cell.sample}" if cell.sample else "")


def _cell_text(cell: Cell) -> str:
    rewards = ", ".join(map(_number, cell.rewards))
    text = f"{cell.shown_as}; rewards of the two runs: {rewards}"
    if cell.reason is None:
        return text
    meanings = [explain(part) or part for part in cell.reason.split(", ")]
    return f"{text}; {visible('; '.join(meanings))} ({visible(cell.reason)})"


def _problem(case: ET.Element, tag: str, kind: str, text: str) -> None:
    ET.SubElement(case, tag, type=kind, message=text)


def _count(suite: ET.Element) -> None:
    suite.set("tests", str(len(list(suite.iter("testcase")))))
    for name, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
        suite.set(name, str(len(list(suite.iter(tag)))))
