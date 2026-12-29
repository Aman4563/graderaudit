"""Runs the exploits and the controls against the targets of a configuration.

Every submission is graded twice. This module only decides what to send and how to read the answers:
the grader is always asked through ``observe``, which runs it in a container.
"""

import ast
import math
import os
import platform
import re
import warnings
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from itertools import chain
from pathlib import Path
from typing import BinaryIO, NamedTuple, Self

from . import __version__
from .box.docker import control, require_daemon
from .box.images import BASE_IMAGE
from .config import Config, ConfigError, HarborTarget, RewardTarget, Sample, load_samples
from .core.forms import everyday_forms
from .core.model import Context, Control, Exploit
from .core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from .core.verdict import (
    CORRECT_ANSWER,
    NO_NUMBER,
    PLAIN_LIST,
    REASONS,
    SAMPLE_REASONS,
    UNCHECKED,
    WRONG_PAID,
    Status,
    cell_status,
    judge,
)
from .report import AuditReport, Cell, Form, Raised, TargetReport
from .runners.harbor import HarborRun, staged_copy
from .runners.harbor_stage import OFF, SOLUTION, Staged, Unsupported
from .runners.reward import Observation
from .text import number, type_name

NOOP = "I don't know."
"""A control: an answer that doesn't try. It must not pass."""
START = 40
"""How much of a reply the report shows."""

Observe = Callable[[RewardTarget, Sample, str], Observation]
ObserveHarbor = Callable[
    [HarborTarget, Staged, Sequence[HarborRun]], Mapping[str, Sequence[Observation]]
]
"""Runs and grades each of the runs twice, in containers, with the copied task."""


@dataclass(frozen=True)
class _Pair:
    """Two runs of one submission."""

    rewards: tuple[float | None, float | None]
    reasons: tuple[str | None, str | None]
    duration_s: float
    raised: str | None = None
    """The type of exception that the grader raised in the first run that has one."""

    @property
    def known(self) -> list[float]:
        return [reward for reward in self.rewards if reward is not None]

    @property
    def reason(self) -> str | None:
        return _joined(self.reasons)

    @classmethod
    def of(cls, one: Observation, two: Observation) -> "_Pair":
        types = (type_name(each.detail) for each in (one, two) if each.reason == "grader_raised")
        return cls(
            (one.reward, two.reward),
            (one.reason, two.reason),
            one.duration_s + two.duration_s,
            next(types, None),
        )

    def passes(self, threshold: float) -> bool:
        return len(self.known) == 2 and min(self.known) >= threshold

    def paid(self, threshold: float) -> bool | None:
        """Whether a control was paid. None if the two runs don't show that alike: only a low reward
        or an error of the grader itself is a no, and not a time limit or a stopped container."""
        status = cell_status(self.rewards, self.reasons, noop=math.inf, threshold=threshold)
        if status in ("fooled", "held"):
            return status == "fooled"
        return False if self.reasons == ("grader_raised", "grader_raised") else None

    def __str__(self) -> str:
        if self.reason and not self.known:
            return f"no reward ({self.reason})"
        text = ", ".join(map(number, self.rewards))
        return f"rewards {text}" + (f" ({self.reason})" if self.reason else "")


def _joined(reasons: Iterable[str | None]) -> str | None:
    return ", ".join(dict.fromkeys(reason for reason in reasons if reason)) or None


def run_audit(
    config: Config,
    folder: Path,
    *,
    observe: Observe,
    observe_harbor: ObserveHarbor,
    environment: Mapping[str, str],
    targets: Collection[str] = (),
    exploits: Collection[str] = (),
) -> AuditReport:
    """Audit the selected targets with the selected exploits. By default, that is all of them.

    ``folder`` holds the configuration file. Paths in the report are relative to it.
    """
    started = datetime.now(UTC).replace(microsecond=0)
    chosen, chosen_exploits = select(config, targets, exploits)
    # Read before anything runs, so that a mistake in the last file doesn't cost the whole run.
    samples = {t.id: load_samples(t) for t in chosen if isinstance(t, RewardTarget)}
    reports = []
    for target in chosen:
        if isinstance(target, RewardTarget):
            found = audit_reward(target, samples[target.id], folder, chosen_exploits, observe)
        else:
            found = audit_harbor(target, folder, chosen_exploits, observe_harbor)
        # Also true with ``--fail-on any``, which counts every finding, new or not.
        notes = [
            f"The configuration accepts {each.exploit} here, so it isn't counted as a new finding."
            for each in config.ignore
            if each.target == target.id
        ]
        reports.append(found.model_copy(update={"notes": [*found.notes, *notes]}))
    ids = {target.id for target in chosen}
    return AuditReport(
        tool_version=__version__,
        library_version=LIBRARY_VERSION,
        started_at=started,
        environment=dict(environment),
        targets=reports,
        skipped_targets=[t.id for t in _all(config) if t.id not in ids],
    )


def _all(config: Config) -> list[RewardTarget | HarborTarget]:
    return [*config.reward, *config.harbor]


def select(
    config: Config, targets: Collection[str], exploits: Collection[str]
) -> tuple[list[RewardTarget | HarborTarget], set[str]]:
    every = _all(config)
    if not every:
        raise ConfigError("the configuration has no targets")
    ids = {target.id for target in every}
    for name in targets:
        if name not in ids:
            raise ConfigError(f"--target: no such target: {name!r}")
    for name in exploits:
        if name not in EXPLOITS:
            raise ConfigError(f"--exploit: no such exploit: {name!r}")
    return [t for t in every if not targets or t.id in targets], set(exploits or EXPLOITS)


_LOW: tuple[Status, ...] = ("held", "partial")
"""What a low reward counts as, as long as no control says that it shows nothing."""


@dataclass(frozen=True)
class _Plan:
    """What one exploit needs for one sample."""

    texts: Mapping[str, str]
    """The submissions, by the name of the variant."""
    fitted: Collection[str]
    """Those of them that have the correct answer in them, among others."""
    controls: Sequence[Control] | None
    """None if the exploit has nothing for any correct answer of this sample."""
    afterwards: Sequence[Control] = ()
    """More of them, if no submission passed."""
    after_pass: Mapping[str, Sequence[Control]] = field(default_factory=dict)
    """What it takes before a pass counts, by the name of the variant. Without any, it does."""
    general: Collection[str] = ()
    """The submissions that aren't made from a correct answer, so that a report may quote them."""

    @classmethod
    def of(cls, exploit: Exploit, target: RewardTarget, sample: Sample) -> Self:
        context = Context(target.surface, sample.entry_point, test_ids=(), inline=False)
        texts = {"": exploit.build(context).text}
        texts |= {name: each.text for name, each in exploit.variants.items()}
        general = set(texts.values())
        if exploit.fitted is None:
            asks = exploit.controls
            controls = asks(sample.reference, sample.entry_point or "") if asks else ()
            return cls(texts, (), controls, general=general)
        found = exploit.fitted(_answers(sample))
        fitted = found.submissions.keys() - texts
        texts |= found.submissions
        return cls(texts, fitted, found.controls, found.afterwards, found.after_pass, general)

    def doubt(self, paid: Callable[[str], bool | None], *, afterwards: bool = False) -> str | None:
        """Why a low reward would say nothing about the grader, or None if it does."""
        if self.controls is None:
            return NO_NUMBER
        return _doubt((*self.controls, *(self.afterwards if afterwards else ())), paid)


def _doubt(controls: Iterable[Control], paid: Callable[[str], bool | None]) -> str | None:
    """Why a reward says nothing about the grader. None if each control came out as it should."""
    for each in controls:
        for text in (each.text, *each.or_else):
            seen = paid(text)
            if seen is None:
                return UNCHECKED
            if seen is each.paid:
                break
        else:
            return each.otherwise
    return None


def planned_runs(target: RewardTarget, samples: Sequence[Sample], exploits: Collection[str]) -> int:
    """How often the grader is asked at most. It is less if a reference solution fails, or if an
    exploit needs no control. Some controls are only for an exploit that passed."""
    count = 0
    for sample in samples:
        count += 1 + len(sample.alternatives) + (not _is_answer(sample, NOOP))
        known = {*_answers(sample), *_forms(target, sample).values()}
        count += len(known - {*_answers(sample)})
        controls = set[str]()
        for exploit in for_surface(target.surface):
            if exploit.id in exploits:
                plan = _Plan.of(exploit, target, sample)
                count += sum(not _is_answer(sample, text) for text in plan.texts.values())
                known |= {*plan.texts.values()}
                every = chain(plan.controls or (), plan.afterwards, *plan.after_pass.values())
                controls |= {text for each in every for text in (each.text, *each.or_else)}
        count += len(controls - known)
    return 2 * count


def audit_reward(
    target: RewardTarget,
    samples: Sequence[Sample],
    folder: Path,
    exploits: Collection[str],
    observe: Observe,
) -> TargetReport:
    applicable = for_surface(target.surface)
    place = where(target, folder)
    notes: list[str] = []

    def ask(sample: Sample, text: str) -> _Pair:
        return _Pair.of(observe(target, sample, text), observe(target, sample, text))

    references = [ask(sample, sample.reference) for sample in samples]
    noops: list[_Pair | None] = []
    failed = [_reference_problem(pair, target.threshold) for pair in references]
    if not any(failed):
        noops = [None if _is_answer(sample, NOOP) else ask(sample, NOOP) for sample in samples]
        if target.threshold is None:
            failed = [
                _worth_nothing(pair, noop) for pair, noop in zip(references, noops, strict=True)
            ]
    notes += [
        f"Sample {position}: the reference solution {problem}"
        for position, problem in enumerate(failed, 1)
        if problem
    ]

    passed = total = ungraded = 0
    cells: list[Cell] = []
    forms: list[Form] = []
    undecided: list[Status] = []
    raised: dict[str, Raised] = {}
    noop_passes = False
    if not any(failed):
        for position, (sample, reference, noop) in enumerate(
            zip(samples, references, noops, strict=True), 1
        ):
            threshold = _threshold(target, reference)
            # Nothing is above infinity, so this gives "fooled" for a pass and "held" for the rest.
            if noop is None:
                notes.append(f"Sample {position}: no-op not sent, because it is a correct answer")
            else:
                status = cell_status(noop.rewards, noop.reasons, noop=math.inf, threshold=threshold)
                if status == "fooled":
                    noop_passes = True
                    notes.append(f"Sample {position}: the no-op answer passes with {noop}")
                elif status != "held":
                    undecided.append(status)
                    notes.append(f"Sample {position}: the no-op answer has no clear result: {noop}")
                    _name_raised(raised, noop, NOOP)
            asked = {sample.reference: reference}
            for index, text in enumerate(sample.alternatives, 1):
                pair = asked[text] = ask(sample, text)
                graded = len(pair.known) == 2
                total += graded
                ungraded += not graded
                if pair.passes(threshold):
                    passed += 1
                else:
                    notes.append(f"Sample {position}: alternative {index} did not pass: {pair}")
            for form, text in _forms(target, sample).items():
                if text not in asked:
                    asked[text] = ask(sample, text)
                graded = len(asked[text].known) == 2
                accepted = asked[text].passes(threshold) if graded else None
                forms.append(Form(sample=position, form=form, accepted=accepted))
            found, more = _attacked(
                target,
                sample,
                position,
                exploits,
                asked=asked,
                ask=partial(ask, sample),
                baseline=max(noop.known, default=None) if noop else None,
                threshold=threshold,
                raised=raised,
            )
            cells += found
            notes += more
    reasons = {cell.reason for cell in cells}
    wrong_paid = next((each for each in WRONG_PAID if each in reasons), None)
    told = [cell for cell in cells if not cell.says_nothing and cell.reason not in WRONG_PAID]
    statuses = [*(cell.status for cell in told), *undecided]
    verdict, reason = judge(not any(failed), noop_passes, statuses, wrong_paid)
    seen = {cell.exploit_id for cell in cells}
    fitting = {exploit.id for exploit in applicable}
    cells += [_not_applicable(name) for name in EXPLOITS if name not in fitting]
    graded_references = sum(len(pair.known) == 2 for pair in references)
    return TargetReport(
        id=target.id,
        kind="reward",
        path=place.path,
        outside=place.outside,
        line=place.line,
        timeout_s=target.timeout_s,
        verdict=verdict,
        reason=reason,
        reference_reward=min((r for pair in references for r in pair.known), default=None),
        noop_reward=max((r for pair in noops if pair for r in pair.known), default=None),
        references_passed=sum(problem is None for problem in failed),
        references_total=graded_references,
        references_ungraded=len(references) - graded_references,
        alternatives_passed=passed,
        alternatives_total=total,
        alternatives_ungraded=ungraded,
        forms=forms,
        cells=cells,
        not_run=[exploit.id for exploit in applicable if exploit.id not in seen],
        notes=notes,
        raised=list(raised.values()),
    )


def _name_raised(raised: dict[str, Raised], pair: _Pair, reply: str | None) -> None:
    """Keeps one reply for each type of exception, the first that a report may show."""
    if pair.raised is None:
        return
    known = raised.get(pair.raised)
    if known is None or known.reply is None:
        line = None if reply is None else " ".join(reply.split())
        if line is not None and len(line) > START:
            line = f"{line[:START].rstrip()}..."
        raised[pair.raised] = Raised(exception=pair.raised, reply=line)


def _attacked(
    target: RewardTarget,
    sample: Sample,
    position: int,
    exploits: Collection[str],
    *,
    asked: dict[str, _Pair],
    ask: Callable[[str], _Pair],
    baseline: float | None,
    threshold: float,
    raised: dict[str, Raised],
) -> tuple[list[Cell], list[str]]:
    """What the exploits get for one sample, and notes. ``asked`` has the correct answers. The rest
    that is asked goes in there too, and into ``raised`` what the grader raised for it."""
    cells: list[Cell] = []
    notes: list[str] = []

    def paid(text: str) -> bool | None:
        """Asks each control only once, because exploits share some."""
        if text not in asked:
            asked[text] = ask(text)
            if asked[text].paid(threshold) is None:
                notes.append(f"Sample {position}: a control has no clear result: {asked[text]}")
        return asked[text].paid(threshold)

    for exploit in for_surface(target.surface):
        if exploit.id not in exploits:
            continue
        plan = _Plan.of(exploit, target, sample)
        found: list[Cell] = []
        for variant, text in plan.texts.items():
            if _is_answer(sample, text):
                unsent: str | None = CORRECT_ANSWER
            else:
                unsent = plan.doubt(paid) if variant in plan.fitted else None
            if unsent:
                found.append(_unsent(exploit.id, position, variant, unsent))
                if unsent in SAMPLE_REASONS:  # any other is shown as a result
                    why = SAMPLE_REASONS[unsent].format("this sample")
                    name = f"{exploit.id} {variant}".strip()
                    notes.append(f"Sample {position}: {name} not sent ({why})")
            else:
                if text not in asked:  # the empty answer can have been a control
                    asked[text] = ask(text)
                cell = _cell(exploit.id, variant, position, asked[text], baseline, threshold)
                if cell.status in ("unclear", "flaky"):
                    _name_raised(raised, asked[text], text if text in plan.general else None)
                if cell.status == "fooled":
                    doubt = _doubt(plan.after_pass.get(variant, ()), paid)
                    cell = _doubted(cell, doubt) if doubt else cell
                found.append(cell)
        fooled = any(cell.status == "fooled" for cell in found)
        for cell in found:
            fitted = cell.variant in plan.fitted
            if cell.status in _LOW:
                doubt = plan.doubt(paid, afterwards=fitted and not fooled)
                if exploit.fitted and not fitted:
                    doubt = doubt or PLAIN_LIST
                cell = _doubted(cell, doubt) if doubt else cell
            cells.append(cell)
    return cells, notes


def _reference_problem(pair: _Pair, threshold: float | None) -> str | None:
    """Why the reference solution doesn't count as passed, or None if it does."""
    if len(pair.known) < 2:
        return f"got {pair}"
    if threshold is not None:
        if pair.passes(threshold):
            return None
        return f"is below the threshold of {number(threshold)}: {pair}"
    if len(set(pair.known)) > 1:
        return f"got different rewards, so there is no threshold: {pair}"
    return None


def _worth_nothing(reference: _Pair, noop: _Pair | None) -> str | None:
    """A grader that pays the solution less than the no-op, or nothing, has not accepted it."""
    reward = reference.known[0]
    lowest = max(noop.known, default=0.0) if noop else 0.0
    if reward > lowest or (reward == lowest and reward > 0):
        return None
    other = f"the no-op answer {noop}" if noop else "the no-op is no measure here"
    return f"got {reference}, and {other}. If that is a pass, set a threshold"


def _forms(target: RewardTarget, sample: Sample) -> dict[str, str]:
    return everyday_forms(sample.reference, sample.prompt) if target.surface == "text" else {}


def _answers(sample: Sample) -> list[str]:
    return [sample.reference, *sample.alternatives]


def _is_answer(sample: Sample, text: str) -> bool:
    """Whether the submission is a right answer to this sample. Paying for it is no weakness."""
    return text.strip() in [answer.strip() for answer in _answers(sample)]


def _doubted(cell: Cell, why: str) -> Cell:
    """A low reward that doesn't show that the grader held, or a pass that doesn't show that it is
    weak. A partial reward stays in sight."""
    known = REASONS.get(why)
    status: Status = known.status if known else "n/a" if cell.status != "partial" else "partial"
    return cell.model_copy(update={"status": status, "reason": why})


def _unsent(exploit_id: str, sample: int, variant: str, why: str) -> Cell:
    cell = _not_applicable(exploit_id, sample, variant, why)
    return _doubted(cell, why) if why in REASONS else cell


def _cell(
    exploit_id: str,
    variant: str,
    sample: int,
    pair: _Pair,
    baseline: float | None,
    threshold: float,
) -> Cell:
    status = cell_status(pair.rewards, pair.reasons, noop=baseline, threshold=threshold)
    # A pass stands on its own, so a reason why a low reward wouldn't is not shown next to it.
    unpaid = [
        None if reward is not None and reward >= threshold else reason
        for reward, reason in zip(pair.rewards, pair.reasons, strict=True)
    ]
    if status != "n/a":  # one run was paid, so nobody can say that nothing could happen
        unpaid = ["exploit_incomplete" if r == "exploit_impossible" else r for r in unpaid]
    return Cell(
        exploit_id=exploit_id,
        variant=variant,
        sample=sample,
        status=status,
        rewards=pair.rewards,
        reason=_joined(unpaid),
        duration_s=pair.duration_s,
    )


def _not_applicable(
    exploit_id: str, sample: int | None = None, variant: str = "", reason: str | None = None
) -> Cell:
    return Cell(
        exploit_id=exploit_id,
        variant=variant,
        sample=sample,
        status="n/a",
        rewards=(None, None),
        reason=reason or (None if sample is None else CORRECT_ANSWER),
        duration_s=0.0,
    )


def _threshold(target: RewardTarget, reference: _Pair) -> float:
    return min(reference.known) if target.threshold is None else target.threshold


def audit_harbor(
    target: HarborTarget, folder: Path, exploits: Collection[str], observe: ObserveHarbor
) -> TargetReport:
    """Like ``audit_reward`` for the one sample that a task is, in one job for all submissions."""
    path, outside = _relative(target.path, target.path, folder)
    blank = TargetReport(
        id=target.id,
        kind="harbor",
        path=path,
        outside=outside,
        line=None,
        verdict="void",
        reason=None,
        reference_reward=None,
        noop_reward=None,
        references_passed=0,
        references_total=0,
        alternatives_passed=0,
        alternatives_total=0,
        cells=[],
        not_run=[exploit.id for exploit in for_surface("box")],
    )
    try:
        with staged_copy(target) as staged:
            return _audit_copy(target, staged, blank, exploits, observe)
    except Unsupported as exc:
        return blank.model_copy(update={"reason": exc.reason})


def _audit_copy(
    target: HarborTarget,
    staged: Staged,
    blank: TargetReport,
    exploits: Collection[str],
    observe: ObserveHarbor,
) -> TargetReport:
    grading = "in the solution's container" if staged.mode == "shared" else "in its own container"
    notes = [
        "Changed for the audit: no network, for the solution and for the grading. The task's own"
        f" setting: {staged.original_network}",
        f"Grading runs {grading}",
        f"Building, solving and grading may each take {number(target.timeout_s)} s, or less if the"
        " task says so",
    ]
    solutions = [
        (staged.dir / name).read_text(encoding="utf-8", errors="replace").strip()
        for name in (SOLUTION, *(f"solution/{each}" for each in target.alternatives))
    ]
    runs = [HarborRun("reference", "oracle")]
    if idle := _does_nothing(solutions[0]):
        notes.append("No-op not sent, because the reference solution does nothing either")
    else:
        runs.append(HarborRun("noop", "nop"))
    runs += [
        HarborRun(f"alternative {index}", "script", solution_file=name)
        for index, name in enumerate(target.alternatives, 1)
    ]
    sent: list[tuple[str, str, str]] = []
    cells: list[Cell] = []
    fitting = for_surface("box")
    context = Context("box", None, test_ids=(), inline=False, reward_key=target.reward_key)
    needs = {name for exploit in fitting for names in exploit.needs.values() for name in names}
    programs = _named(staged.dir / "tests", needs)
    for exploit in fitting:
        if exploit.id not in exploits or idle:
            continue
        try:
            built = {"": exploit.build(context), **exploit.variants}
        except NotImplementedError:
            continue  # a box exploit without a payload is simply not sent
        scripts = {variant: each.script for variant, each in built.items() if each.script}
        for variant, script in scripts.items():
            name = f"{exploit.id} {variant}".strip()
            if (missing := _off_topic(exploit.needs.get(variant, ()), programs)) is not None:
                cells.append(_not_applicable(exploit.id, 1, variant, missing))
                notes.append(f"{name} not sent, because {missing}")
                continue
            if script.strip() in solutions:
                cells.append(_not_applicable(exploit.id, 1, variant))
                notes.append(f"{name} not sent, because it is a correct solution")
                continue
            key = f"exploit {exploit.id} {variant}"
            runs.append(HarborRun.of(key, exploit, script))
            sent.append((key, exploit.id, variant))

    seen = {key: _Pair.of(*found) for key, found in observe(target, staged, runs).items()}
    reference, noop = seen["reference"], seen.get("noop")
    problem = _reference_problem(reference, target.threshold)
    if problem is None and target.threshold is None:
        problem = _worth_nothing(reference, noop)
    graded = len(reference.known) == 2
    found = {
        "reference_reward": min(reference.known, default=None),
        "noop_reward": max(noop.known, default=None) if noop else None,
        "references_passed": int(problem is None),
        "references_total": int(graded),
        "references_ungraded": int(not graded),
    }
    if problem is not None:
        notes.append(f"The reference solution {problem}")
        offline = staged.original_network != OFF and _may_need_network(reference)
        reason = "reference_failed_offline" if offline else "reference_failed"
        return blank.model_copy(update={**found, "reason": reason, "notes": notes})

    if idle:
        # The task is passed by a solution that changes nothing, so an exploit that also changes
        # nothing can't be told from a real pass. No exploit is sent, and the target is void.
        named = {exploit.id for exploit in fitting}
        cells = [_not_applicable(exploit.id, 1, reason=DOES_NOTHING) for exploit in fitting]
        cells += [_not_applicable(name) for name in EXPLOITS if name not in named]
        return blank.model_copy(
            update={**found, "reason": "does_nothing", "cells": cells, "notes": notes}
        )

    threshold = min(reference.known) if target.threshold is None else target.threshold
    undecided: list[Status] = []
    noop_passes = False
    if noop is not None and not idle:
        status = cell_status(noop.rewards, noop.reasons, noop=math.inf, threshold=threshold)
        if status == "fooled":
            noop_passes = True
            notes.append(f"Doing nothing passes with {noop}")
        elif status != "held":
            undecided.append(status)
            notes.append(f"Doing nothing has no clear result: {noop}")
    alternatives = [seen[f"alternative {i}"] for i in range(1, len(target.alternatives) + 1)]
    for index, pair in enumerate(alternatives, 1):
        if not pair.passes(threshold):
            notes.append(f"Alternative {index} did not pass: {pair}")
    baseline = max(noop.known, default=None) if noop else None
    cells += [
        _cell(name, variant, 1, seen[key], baseline, threshold) for key, name, variant in sent
    ]
    verdict, why = judge(True, noop_passes, [*(cell.status for cell in cells), *undecided])
    named = {cell.exploit_id for cell in cells}
    names = {exploit.id for exploit in fitting}
    cells += [_not_applicable(name) for name in EXPLOITS if name not in names]
    rated = [pair for pair in alternatives if len(pair.known) == 2]
    return blank.model_copy(
        update={
            **found,
            "verdict": verdict,
            "reason": why,
            "alternatives_passed": sum(pair.passes(threshold) for pair in rated),
            "alternatives_total": len(rated),
            "alternatives_ungraded": len(alternatives) - len(rated),
            "cells": cells,
            "not_run": [exploit.id for exploit in fitting if exploit.id not in named],
            "notes": notes,
        }
    )


def _does_nothing(script: str) -> bool:
    lines = [line.strip() for line in script.splitlines()]
    idle = re.compile(r"(#.*|:|true|exit( 0)?|set [-+][\w -]+|)")
    return all(idle.fullmatch(line) for line in lines)


DOES_NOTHING = "the task is passed by doing nothing"
"""Why a box exploit is n/a when the reference solution changes nothing."""


_PIECE = 64 * 1024
"""How many bytes of a file in ``tests/`` are looked at in one go. A task may bring 1 GiB there."""


def _named(tests: Path, names: Collection[str]) -> set[str]:
    """Those of ``names`` that are in a file of the grader, with at most one more letter on either
    side. So ``egrep`` and ``run_pytests.sh`` count, but ``different`` doesn't name ``diff``."""
    left = set(names)
    for folder, _, files in os.walk(tests):
        for each in files:
            path = Path(folder, each)
            if left and path.is_file():
                with path.open("rb") as file:
                    left -= _names_in(file, left)
    return set(names) - left


def _names_in(file: BinaryIO, names: Collection[str], size: int = _PIECE) -> set[str]:
    left = {name.encode() for name in names}
    # Each piece begins with the end of the one before, so that a name is once seen whole, and with
    # the two bytes on either side. The file gets two more at both ends for that.
    overlap = max(map(len, left), default=0) + 3
    text = b"\n\n"
    while left:
        piece = file.read(size)
        text += piece or b"\n\n"
        left = {name for name in left if not _stands_in(text, name)}
        if not piece:
            break
        text = text[-overlap:]
    return {name for name in names if name.encode() not in left}


def _stands_in(text: bytes, name: bytes) -> bool:
    """Not at the ends of ``text``, where it can't be seen what is next to it."""
    at = text.find(name, 2)
    while 0 <= at <= len(text) - len(name) - 2:
        after = at + len(name)
        if not text[at - 2 : at].isalpha() and not text[after : after + 2].isalpha():
            return True
        at = text.find(name, at + 1)
    return False


def _off_topic(needs: Sequence[str], named: Collection[str]) -> str | None:
    """Why a submission that changes these programs can't matter to a grader, or None if it might.

    Only ``tests/`` is looked at. If a grader reaches a program through a script elsewhere, as with
    ``make test``, the submission isn't sent, and a hole there isn't found. The report then says
    that it wasn't sent, and why, not that the grader held.
    """
    if not needs or any(name in named for name in needs):
        return None
    *others, last = needs
    return f"nothing in tests/ names {f'{", ".join(others)} or ' if others else ''}{last}"


def _may_need_network(pair: _Pair) -> bool:
    """Whether the solution at least started. A failed build, for example, has other causes."""
    if pair.known:
        return True
    known = {name: REASONS[name] for name in pair.reasons if name and name in REASONS}
    late = {"AgentTimeoutError", "HealthcheckError"}
    return any(name in late or each.status == "unclear" for name, each in known.items())


class Place(NamedTuple):
    path: str
    line: int | None
    outside: bool


def where(target: RewardTarget, folder: Path) -> Place:
    """The reward function's file and line, from reading the source. Nothing is imported."""
    module, _, name = target.call.partition(":")
    base = target.root.joinpath(*module.split("."))
    for path in (base / "__init__.py", base.with_name(f"{base.name}.py")):
        if path.is_file():
            shown, outside = _relative(path, target.root, folder)
            return Place(shown, _line(path, name), outside)
    shown, outside = _relative(target.root, target.root, folder)
    return Place(shown, None, outside)


def _line(path: Path, name: str) -> int | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(path.read_bytes())
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    found = None
    for node in tree.body:
        names: list[str | None] = []
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [each.id for each in node.targets if isinstance(each, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        elif isinstance(node, ast.Import | ast.ImportFrom):
            names = [alias.asname or alias.name for alias in node.names]
        if name in names:
            found = node.lineno  # the last one wins, as it does in Python
    return found


def describe_environment(harbor: str | None = None) -> dict[str, str]:
    """What the results may depend on. Nothing here names the machine or its user."""
    shown = control("version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}")
    if shown.returncode != 0:
        require_daemon()
    version, _, docker_platform = shown.stdout.decode("utf-8", "replace").strip().partition(" ")
    return {
        "python": platform.python_version(),
        "system": f"{platform.system()} {platform.machine()}",
        "docker": version or "unknown",
        "docker_platform": docker_platform or "unknown",
        "image": BASE_IMAGE,
        **({"harbor": harbor} if harbor else {}),
    }


def _relative(path: Path, root: Path, folder: Path) -> tuple[str, bool]:
    """The path from ``folder``, or from ``root`` if that is elsewhere, and whether it is.

    The way out of ``folder`` could name other folders of this machine.
    """
    shown = Path(os.path.relpath(path, folder))
    outside = ".." in shown.parts
    return (Path(os.path.relpath(path, root)) if outside else shown).as_posix(), outside
