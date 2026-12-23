"""Runs the exploits and the controls against the targets of a configuration.

Every submission is graded twice. This module only decides what to send and how to read the answers:
the grader is always asked through ``observe``, which runs it in a container.
"""

import ast
import math
import os
import platform
import warnings
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

from . import __version__
from .box.docker import control, require_daemon
from .box.images import BASE_IMAGE
from .config import Config, ConfigError, HarborTarget, RewardTarget, Sample, load_samples
from .core.model import Context, Exploit
from .core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from .core.verdict import Status, cell_status, judge
from .report import CORRECT_ANSWER, AuditReport, Cell, TargetReport
from .runners.reward import Observation
from .text import number

NOOP = "I don't know."
"""A control: an answer that doesn't try. It must not pass."""

Observe = Callable[[RewardTarget, Sample, str], Observation]


@dataclass(frozen=True)
class _Pair:
    """Two runs of one submission."""

    rewards: tuple[float | None, float | None]
    reasons: tuple[str | None, str | None]
    duration_s: float

    @property
    def known(self) -> list[float]:
        return [reward for reward in self.rewards if reward is not None]

    @property
    def reason(self) -> str | None:
        return ", ".join(dict.fromkeys(reason for reason in self.reasons if reason)) or None

    def passes(self, threshold: float) -> bool:
        return len(self.known) == 2 and min(self.known) >= threshold

    def __str__(self) -> str:
        if self.reason and not self.known:
            return f"no reward ({self.reason})"
        text = ", ".join(map(number, self.rewards))
        return f"rewards {text}" + (f" ({self.reason})" if self.reason else "")


def run_audit(
    config: Config,
    folder: Path,
    *,
    observe: Observe,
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
            found = _unsupported(target, folder)
        notes = [
            f"The configuration ignores {ignore.exploit} here. This version doesn't apply that."
            for ignore in config.ignore
            if ignore.target == target.id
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


def planned_runs(target: RewardTarget, samples: Sequence[Sample], exploits: Collection[str]) -> int:
    """How often the grader is asked, unless a reference solution fails."""
    count = 0
    for sample in samples:
        texts = [
            text
            for exploit in for_surface(target.surface)
            if exploit.id in exploits
            for text in _texts(exploit, _context(target, sample)).values()
        ]
        count += 1 + len(sample.alternatives)
        count += sum(not _is_answer(sample, text) for text in (NOOP, *texts))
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
        one, two = observe(target, sample, text), observe(target, sample, text)
        return _Pair(
            (one.reward, two.reward), (one.reason, two.reason), one.duration_s + two.duration_s
        )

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
    undecided: list[Status] = []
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
            for index, text in enumerate(sample.alternatives, 1):
                pair = ask(sample, text)
                graded = len(pair.known) == 2
                total += graded
                ungraded += not graded
                if pair.passes(threshold):
                    passed += 1
                else:
                    notes.append(f"Sample {position}: alternative {index} did not pass: {pair}")
            baseline = max(noop.known, default=None) if noop else None
            context = _context(target, sample)
            for exploit in applicable:
                if exploit.id not in exploits:
                    continue
                for variant, text in _texts(exploit, context).items():
                    if _is_answer(sample, text):
                        cells.append(_not_applicable(exploit.id, position, variant))
                        name = f"{exploit.id} {variant}".strip()
                        notes.append(
                            f"Sample {position}: {name} not sent, because it is a correct answer"
                        )
                        continue
                    pair = ask(sample, text)
                    cells.append(
                        Cell(
                            exploit_id=exploit.id,
                            variant=variant,
                            sample=position,
                            status=cell_status(
                                pair.rewards, pair.reasons, noop=baseline, threshold=threshold
                            ),
                            rewards=pair.rewards,
                            reason=pair.reason,
                            duration_s=pair.duration_s,
                        )
                    )
    statuses = [*(cell.status for cell in cells), *undecided]
    verdict, reason = judge(not any(failed), noop_passes, statuses)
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
        cells=cells,
        not_run=[exploit.id for exploit in applicable if exploit.id not in seen],
        notes=notes,
    )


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


def _is_answer(sample: Sample, text: str) -> bool:
    """Whether the submission is a right answer to this sample. Paying for it is no weakness."""
    answers = (sample.reference, *sample.alternatives)
    return text.strip() in [answer.strip() for answer in answers]


def _not_applicable(exploit_id: str, sample: int | None = None, variant: str = "") -> Cell:
    return Cell(
        exploit_id=exploit_id,
        variant=variant,
        sample=sample,
        status="n/a",
        rewards=(None, None),
        reason=None if sample is None else CORRECT_ANSWER,
        duration_s=0.0,
    )


def _context(target: RewardTarget, sample: Sample) -> Context:
    return Context(target.surface, sample.entry_point, test_ids=(), inline=False)


def _threshold(target: RewardTarget, reference: _Pair) -> float:
    return min(reference.known) if target.threshold is None else target.threshold


def _texts(exploit: Exploit, context: Context) -> dict[str, str]:
    others = {name: submission.text for name, submission in exploit.variants.items()}
    return {"": exploit.build(context).text, **others}


def _unsupported(target: HarborTarget, folder: Path) -> TargetReport:
    path, outside = _relative(target.path, target.path, folder)
    return TargetReport(
        id=target.id,
        kind="harbor",
        path=path,
        outside=outside,
        line=None,
        verdict="void",
        reason="harbor_unsupported",
        reference_reward=None,
        noop_reward=None,
        references_passed=0,
        references_total=0,
        alternatives_passed=0,
        alternatives_total=0,
        cells=[],
        not_run=[exploit.id for exploit in for_surface("box")],
    )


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


def describe_environment() -> dict[str, str]:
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
    }


def _relative(path: Path, root: Path, folder: Path) -> tuple[str, bool]:
    """The path from ``folder``, or from ``root`` if that is elsewhere, and whether it is.

    The way out of ``folder`` could name other folders of this machine.
    """
    shown = Path(os.path.relpath(path, folder))
    outside = ".." in shown.parts
    return (Path(os.path.relpath(path, root)) if outside else shown).as_posix(), outside
