"""Audits a reward function: what is sent for each sample, and how the answers are read.

Nothing here needs Docker or Harbor, so that it also runs in a browser. The grader is always asked
through ``observe``.
"""

import ast
import math
import os
import warnings
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from itertools import chain
from pathlib import Path
from typing import NamedTuple, Self

from .config import RewardTarget, Sample
from .core.forms import everyday_forms
from .core.model import Context, Control, Exploit
from .core.registry import EXPLOITS, for_surface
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
from .observation import Observation
from .report import Cell, Form, Raised, TargetReport
from .text import number, type_name

NOOP = "I don't know."
"""A control: an answer that doesn't try. It must not pass."""
START = 40
"""How much of a reply the report shows."""

Observe = Callable[[RewardTarget, Sample, str], Observation]
_LOW: tuple[Status, ...] = ("held", "partial")
"""What a low reward counts as, as long as no control says that it shows nothing."""


@dataclass(frozen=True)
class Pair:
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
        return joined(self.reasons)

    @classmethod
    def of(cls, one: Observation, two: Observation) -> "Pair":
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


def joined(reasons: Iterable[str | None]) -> str | None:
    return ", ".join(dict.fromkeys(reason for reason in reasons if reason)) or None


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


def submissions(target: RewardTarget, sample: Sample) -> dict[tuple[str, str], str]:
    """What each exploit that applies sends for the sample, by the exploit's id and the variant."""
    return {
        (exploit.id, variant): text
        for exploit in for_surface(target.surface)
        for variant, text in _Plan.of(exploit, target, sample).texts.items()
    }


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

    def ask(sample: Sample, text: str) -> Pair:
        return Pair.of(observe(target, sample, text), observe(target, sample, text))

    references = [ask(sample, sample.reference) for sample in samples]
    noops: list[Pair | None] = []
    failed = [reference_problem(pair, target.threshold) for pair in references]
    if not any(failed):
        noops = [None if _is_answer(sample, NOOP) else ask(sample, NOOP) for sample in samples]
        if target.threshold is None:
            failed = [
                worth_nothing(pair, noop) for pair, noop in zip(references, noops, strict=True)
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
    cells += [not_applicable(name) for name in EXPLOITS if name not in fitting]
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


def _name_raised(raised: dict[str, Raised], pair: Pair, reply: str | None) -> None:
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
    asked: dict[str, Pair],
    ask: Callable[[str], Pair],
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
                cell = as_cell(exploit.id, variant, position, asked[text], baseline, threshold)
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


def reference_problem(pair: Pair, threshold: float | None) -> str | None:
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


def worth_nothing(reference: Pair, noop: Pair | None) -> str | None:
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
    cell = not_applicable(exploit_id, sample, variant, why)
    return _doubted(cell, why) if why in REASONS else cell


def as_cell(
    exploit_id: str,
    variant: str,
    sample: int,
    pair: Pair,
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
        reason=joined(unpaid),
        duration_s=pair.duration_s,
    )


def not_applicable(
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


def _threshold(target: RewardTarget, reference: Pair) -> float:
    return min(reference.known) if target.threshold is None else target.threshold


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
            shown, outside = relative(path, target.root, folder)
            return Place(shown, _line(path, name), outside)
    shown, outside = relative(target.root, target.root, folder)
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


def relative(path: Path, root: Path, folder: Path) -> tuple[str, bool]:
    """The path from ``folder``, or from ``root`` if that is elsewhere, and whether it is.

    The way out of ``folder`` could name other folders of this machine.
    """
    shown = Path(os.path.relpath(path, folder))
    outside = ".." in shown.parts
    return (Path(os.path.relpath(path, root)) if outside else shown).as_posix(), outside
