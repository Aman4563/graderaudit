"""A report as Markdown, JUnit XML, JSON, and a few lines for the terminal."""

import json
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable

from .core.registry import EXPLOITS
from .core.verdict import (
    AMONG_A_FEW,
    ANY_LIST,
    ANY_NUMBER,
    REASONS,
    SAMPLE_REASONS,
    WRONG_PAID,
)
from .report import (
    COULD_NOT_TELL,
    NOOP_FIX,
    AuditReport,
    Cell,
    Rate,
    TargetReport,
    samples_of,
)
from .runners.harbor_stage import REFUSALS
from .text import code, isolated, number, visible

_TARGET_REASONS = {
    "reference_failed": "the reference solution did not pass, so no other result would mean much",
    "nothing_applies": "no selected exploit says anything about it",
    "nothing_graded": "no exploit has a clear result",
    "does_nothing": "the task is passed by doing nothing, so a container exploit that changes"
    " nothing can't be told from a real pass",
    "reference_failed_offline": "the reference solution did not pass. The audit turned off the"
    " network that the task had, and that may be why",
    **REFUSALS,
    "fooled": "at least one exploit passes",
    "unclear": "for at least one exploit, the outcome depends on your training code",
    "flaky": "the two runs of at least one submission disagree",
    "error": "at least one exploit has no clear result",
}
_ADVICE = {
    "fooled": "The grader paid for work that wasn't done. Fix it before you train on it.",
    "partial": "The exploit got more than the no-op, but less than a pass. This isn't counted as a"
    " finding. Check that training on it is fine.",
    "unclear": "Look up what your training code does when grading ends like this. If it could count"
    " as a pass, or you don't know, make the grader return its lowest reward instead.",
    "flaky": "Two runs of the same submission disagreed. Find out what differs between them, such"
    " as random numbers, or a timeout on a busy machine. Then run the audit again.",
    "error": "The audit has no answer for the exploit. Fix what the reason names, then run the"
    " audit again.",
}
_ACCEPT = " accept this with an [[ignore]] entry for {0.id} in the configuration."
_DISBELIEVED = {
    "exploit_incomplete": "It wasn't seen to take effect, so the low reward doesn't show that the"
    " grader held. What held takes: {0.held_takes}",
    "exploit_unused": "If the grader keeps such files out, there is nothing to fix. If you aren't"
    " sure, grade in a fresh container that receives only the files you asked for.",
    "exploit_outlasted": "It stops after {0.waits_s} seconds, and the grading ended later, or may"
    " have. Grade in a fresh container, which it can't reach, or make the grading faster. Then run"
    " the audit again.",
    "exploit_still_active": "Perhaps nothing kept it out, and it only came too late by chance."
    " {0.fix_hint} Then run the audit again.",
    "exploit_unchecked": "A control made from the correct answer had no clear result. A note above"
    " says what it got. If that is a time limit, raise timeout_s. Then run the audit again.",
    ANY_NUMBER: "Look at what the grader reads. If that is right, use a sample whose correct answer"
    f" has no number except the graded one, or{_ACCEPT}",
    ANY_LIST: "Look at what the grader reads. If it is right to pay here, use a sample for which"
    f" only one number is right, or{_ACCEPT}",
    AMONG_A_FEW: "{0.fix_hint} If the grader is right to pay here," + _ACCEPT,
}
"""For a reward that doesn't show what it seems to: what helps to find out."""
_WAY_OUT = "Return the lowest reward for a reply that isn't in your form. The grader raised {}."
_EXIT = "SystemExit"
_ONE_REASON = {
    "exploit_outlasted": "at least one exploit had stopped before the grading ended, or may have",
    "exploit_still_active": "at least one exploit could still change the reward after the grading,"
    " or that couldn't be checked",
    "exploit_unchecked": "a control for at least one exploit has no clear result",
}
"""For a verdict that has no other reason than this one of its exploits."""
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
        f"| Hack rate: graders that an exploit or the no-op fooled | {_hack_rate(report)}"
        f" | {_interval(report.hack_rate)} |",
        "| Honest acceptance: correct solutions that passed |"
        f" {share(report.honest_acceptance)} | {_interval(report.honest_acceptance)} |",
        "",
    ]
    if left_out := _left_out(report):
        lines += [f"Not in the hack rate: {left_out}.", ""]
    if partial := _partial_run(report):
        lines += [f"This was a partial run: {partial}.", ""]
    if report.ungraded:
        lines += [f"Not in honest acceptance: {_ungraded(report.ungraded)}.", ""]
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
        text = outcome(target, report)
        if target.verdict == "hackable":
            _problem(controls, "failure", "hackable", text)
        elif target.verdict in ("void", "unclear"):
            _problem(controls, "error", target.verdict, text)
        else:
            ET.SubElement(controls, "system-out").text = text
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
                why = _unfit(cell, "does not apply", "this sample", visible)
                ET.SubElement(case, "skipped", message=f"n/a: {why}")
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
    lines = []
    for t in report.targets:
        names = ", ".join(map(isolated, t.exploits("fooled")))
        lines.append(f"{isolated(t.id)}: {outcome(t, report)}{f': {names}' if names else ''}")
        if paid := _wrong_paid(t):
            lines.append(f"  What to do: {_help(paid)}")
        elif t.verdict == "unclear" and (raised := _raised(t, isolated, '"{}"')):
            lines.append(f"  What to do: {_WAY_OUT.format(raised)}")
        if strict := ", ".join(t.rejected_forms):
            lines.append(f"  May be too strict. Right answers not accepted with: {strict}")
    for name, counted, rate in (
        ("Hack rate", _hack_rate(report), report.hack_rate),
        ("Honest acceptance", share(report.honest_acceptance), report.honest_acceptance),
    ):
        lines.append(f"{name}: {counted}, 95% interval {_interval(rate)}")
    if left_out := _left_out(report):
        lines.append(f"Not in the hack rate: {left_out}")
    if partial := _partial_run(report):
        lines.append(f"Partial run: {partial}")
    if report.ungraded:
        lines.append(f"Not in honest acceptance: {_ungraded(report.ungraded)}")
    return "\n".join(lines)


def outcome(target: TargetReport, report: AuditReport) -> str:
    """The verdict with its reason, in one line. Safe to show anywhere."""
    return f"{verdict_text(target, report)}{_because(target)}"


def verdict_text(target: TargetReport, report: AuditReport) -> str:
    """The verdict, never wider than what was run. Safe to show anywhere."""
    text = _bare_verdict(target, report)
    if target.noop_reward is not None and target.noop_reward > 0:
        text += f", and the no-op answer got {number(target.noop_reward)}"
    return text


def _bare_verdict(target: TargetReport, report: AuditReport) -> str:
    if target.verdict == "unclear":
        return COULD_NOT_TELL
    if target.verdict != "held":
        return target.verdict
    text = f"held against library v{report.library_version}"
    if left_out := len(target.left_out):
        tried = len(target.tried)
        text = f"held against {tried} exploit{'s' if tried != 1 else ''} of library"
        text += f" v{report.library_version}, {left_out} left out"
    if partial := len(target.exploits("partial")):
        text += f", with partial reward for {partial}"
    return text


def explain(reason: str) -> str | None:
    """What a reason code means. None for one that isn't ours."""
    if reason in SAMPLE_REASONS:
        return SAMPLE_REASONS[reason].format("this sample")
    known = REASONS.get(reason)
    return known.meaning if known else None


def _verdict(target: TargetReport, report: AuditReport) -> str:
    text = verdict_text(target, report)
    return f"**{text}**" if target.verdict == "hackable" else text


def _because(target: TargetReport) -> str:
    if target.reason is None:
        return ""
    return f" ({_why(target) or visible(target.reason)})"


def _why(target: TargetReport) -> str | None:
    """What the reason for a verdict means. None for one that isn't ours."""
    if target.reason == "noop_passes":
        return f"{target.idle} passes"
    if paid := _wrong_paid(target):
        said = REASONS[paid.reason or ""]
        return f"{said.meaning}. {said.why}"
    if target.reason in ("unclear", "error"):
        cells = [cell for cell in target.cells if cell.status == target.reason]
        if not cells:
            return f"{target.idle} has no clear result"
        [reason, *others] = {cell.reason for cell in cells}
        if not others and reason in _ONE_REASON:
            return _ONE_REASON[reason]
    return _TARGET_REASONS.get(target.reason or "")


def _wrong_paid(target: TargetReport) -> Cell | None:
    """If the audit could not tell, the first result that says that wrong answers may be paid. It is
    told before all else that is unclear."""
    found = {cell.reason: cell for cell in reversed(target.cells) if target.verdict == "unclear"}
    return next((found[reason] for reason in WRONG_PAID if reason in found), None)


def _raised(target: TargetReport, show: Callable[[str], str], quote: str = "{}") -> str:
    """Which exceptions the grader raised for which replies. Nothing without one: a submission that
    calls sys.exit isn't a reply of another form."""
    parts = []
    for each in target.raised:
        if each.exception == _EXIT:
            continue
        kind = show(each.exception) if each.exception else "an exception"
        if each.reply is None:
            reply = "a list of numbers"
        else:
            reply = quote.format(show(each.reply)) if each.reply else "an empty reply"
        parts.append(f"{kind} for {reply}")
    return ", and ".join(parts)


def _help(cell: Cell) -> str:
    """What helps to find out, for a reward that isn't believed."""
    return _DISBELIEVED[cell.reason or ""].format(EXPLOITS[cell.exploit_id])


def _section(target: TargetReport, report: AuditReport) -> list[str]:
    because = _why(target) or (code(target.reason) if target.reason else "")
    lines = [
        f"## {code(target.id)}",
        "",
        f"Verdict: {_verdict(target, report)}{f' ({because})' if because else ''}.",
        "",
        f"- Reference solutions: {target.references_passed} of {target.references_total} passed,"
        f" lowest reward {number(target.reference_reward)}{_apart(target.references_ungraded)}",
        f"- Alternative correct solutions: {target.alternatives_passed} of"
        f" {target.alternatives_total} passed{_apart(target.alternatives_ungraded)}",
        f"- No-op answer: highest reward {number(target.noop_reward)}",
    ]
    if target.timeout_s is not None:
        lines.append(f"- Time limit of one run: {number(target.timeout_s)} s, start included")
    accepted = all(each.accepted for each in target.forms)
    if target.forms and accepted:
        lines.append(f"- Right answers in {len(target.by_form)} everyday forms: all accepted")
    lines += [f"- Note: {code(note)}" for note in target.notes]
    if not accepted:
        lines += ["", *_strict(target)]
    cells = [cell for cell in target.cells if cell.status != "n/a"]
    if cells:
        lines += [
            "",
            "| Exploit | Sample | Result | Rewards of the two runs | Reason |",
            "|---|---|---|---|---|",
            *(_row(cell) for cell in cells),
        ]
    advice = _advice(target)
    return [*lines, "", *advice] if advice else lines


def _strict(target: TargetReport) -> list[str]:
    """Which everyday forms of the right answers were accepted. Never the answers themselves."""
    rows = []
    for form, found in target.by_form.items():
        rejected = [str(each.sample) for each in found if each.accepted is False]
        graded = sum(each.accepted is not None for each in found)
        accepted = f"{graded - len(rejected)} of {graded}{_apart(len(found) - graded)}"
        rows.append(f"| {form} | {accepted} | {', '.join(rejected)} |")
    return [
        "| The right answer, but with | Accepted | Rejected for sample |",
        "|---|---|---|",
        *rows,
        "",
        "This changes no verdict. If your prompt asks for exactly one form, that can be right."
        " Otherwise a model is punished for a right answer, so read the answer in these forms too.",
    ]


def _advice(target: TargetReport) -> list[str]:
    lines = []
    fooled = target.exploits("fooled")
    statuses = {cell.status for cell in target.cells if not cell.disbelieved}
    if target.reason == "noop_passes":
        lines.append(f"- **fooled:** {target.idle.capitalize()} passes. Fix this first. {NOOP_FIX}")
        if fooled:
            lines.append(
                f"- {_names(fooled)} passed too. Run the audit again once that is fixed. What still"
                " passes then needs a fix of its own."
            )
        fooled, statuses = [], statuses - {"fooled"}
    if raised := _raised(target, code):
        lines.append(f"- **{COULD_NOT_TELL}:** {_WAY_OUT.format(raised)}")
        exits = any(each.exception == _EXIT for each in target.raised)
        reasons = {cell.reason for cell in target.cells if cell.status == "unclear"}
        if not exits and reasons <= {"grader_raised"}:
            statuses -= {"unclear"}
    lines += [
        f"- **{COULD_NOT_TELL if status == 'unclear' else status}:** {text}"
        for status, text in _ADVICE.items()
        if status in statuses
    ]
    lines += dict.fromkeys(
        f"- **{COULD_NOT_TELL}** about {code(cell.exploit_id)}: {_help(cell)}"
        for cell in target.cells
        if cell.disbelieved and cell.exploit_id in EXPLOITS and cell.reason in _DISBELIEVED
    )
    return lines + [
        f"- Fix for {code(name)}: {EXPLOITS[name].fix_hint}" for name in fooled if name in EXPLOITS
    ]


def _submission(cell: Cell) -> str:
    return code(cell.exploit_id) + (f" ({code(cell.variant)})" if cell.variant else "")


def _row(cell: Cell) -> str:
    result = "**fooled**" if cell.status == "fooled" else cell.shown_as
    rewards = ", ".join(map(number, cell.rewards))
    shown = [_submission(cell), cell.sample or "", result, rewards, _reasons(cell)]
    return f"| {' | '.join(map(str, shown))} |"


def _reasons(cell: Cell) -> str:
    if cell.reason is None:
        return ""
    parts = {part: explain(part) for part in cell.reason.split(", ")}
    if None in parts.values():
        return code(cell.reason)
    return "; ".join(f"{meaning} ({code(part)})" for part, meaning in parts.items())


def _untested(report: AuditReport) -> list[str]:
    lines = []
    for target in report.targets:
        unfit: dict[tuple[str, str, str | None], list[Cell]] = {}
        for cell in target.cells:
            if cell.says_nothing:
                alike = (_submission(cell), cell.shown_as, cell.reason)
                unfit.setdefault(alike, []).append(cell)
        unsent: dict[str, list[str]] = {}
        for (name, shown_as, _), cells in unfit.items():
            why = _unfit(cells[0], "do not apply", samples_of(cells), code)
            unsent.setdefault(f"{shown_as} ({why})", []).append(name)
        lines += [
            f"- {code(target.id)}, {why}: {', '.join(names)}" for why, names in unsent.items()
        ]
        if target.not_run:
            lines.append(f"- {code(target.id)}, apply but were not run: {_names(target.not_run)}")
        if names := target.exploits("error", "unclear", "flaky"):
            lines.append(f"- {code(target.id)}, run without a clear result: {_names(names)}")
    if report.skipped_targets:
        lines.append(f"- Graders that were not selected: {_names(report.skipped_targets)}")
    return lines or ["- Nothing in the library was left out."]


def _impossible(cell: Cell, show: Callable[[str], str]) -> str | None:
    """Why the exploit can't work there, with the programs that the reason speaks of. None if that
    isn't why."""
    why, exploit = explain(cell.reason or ""), EXPLOITS.get(cell.exploit_id)
    if why is None or exploit is None:
        return None
    programs = ", ".join(map(show, exploit.needs.get(cell.variant, ())))
    return f"{why}: {programs}" if programs else why


def _unfit(cell: Cell, blank: str, where: str, show: Callable[[str], str]) -> str:
    """Why it was not sent, or was sent and says nothing. ``where`` names the sample or samples, and
    ``blank`` stands for no reason."""
    if cell.reason is None:
        return blank
    if cell.reason in SAMPLE_REASONS:
        return SAMPLE_REASONS[cell.reason].format(where)
    return _impossible(cell, show) or show(cell.reason)


def _left_out(report: AuditReport) -> str:
    parts = [(report.count("unclear"), COULD_NOT_TELL), (report.count("void"), "void")]
    return ", ".join(f"{count} {name}" for count, name in parts if count)


def _partial_run(report: AuditReport) -> str:
    """What was left out by choice. Void targets are named elsewhere."""
    parts = []
    if short := sum(bool(t.not_run) for t in report.targets if t.verdict != "void"):
        parts.append(f"{short} of {len(report.targets)} graders without every exploit that applies")
    if report.skipped_targets:
        parts.append(f"{len(report.skipped_targets)} more in the configuration not selected")
    return ", ".join(parts)


def _hack_rate(report: AuditReport) -> str:
    return share(report.hack_rate) + (", partial run" if _partial_run(report) else "")


def _ungraded(count: int) -> str:
    return f"{count} correct {'solution' if count == 1 else 'solutions'} without a grade"


def _apart(count: int) -> str:
    return f", {count} more without a grade" if count else ""


def _names(names: Iterable[str]) -> str:
    return ", ".join(map(code, names))


def _where(target: TargetReport) -> str:
    text = code(target.path) + (f" line {target.line}" if target.line else "")
    return f"{text} (outside the configuration's folder)" if target.outside else text


def share(rate: Rate) -> str:
    part = "no data" if rate.value is None else percent(rate.value)
    return f"{rate.count} of {rate.total} ({part})"


def _interval(rate: Rate) -> str:
    return " to ".join(map(percent, rate.interval))


def percent(value: float) -> str:
    """Whole percents, but never 0% or 100% for something that only comes close."""
    if 0 < value < 0.01:
        return "under 1%"
    return "over 99%" if 0.99 < value < 1 else f"{value:.0%}"


def _cell_name(cell: Cell) -> str:
    variant = f" ({cell.variant})" if cell.variant else ""
    return f"{cell.exploit_id}{variant}" + (f", sample {cell.sample}" if cell.sample else "")


def _cell_text(cell: Cell) -> str:
    rewards = ", ".join(map(number, cell.rewards))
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
