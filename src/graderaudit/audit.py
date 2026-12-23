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

from . import __version__
from .box.docker import control, require_daemon
from .box.images import BASE_IMAGE
from .config import Config, ConfigError, HarborTarget, RewardTarget, Sample, load_samples
from .core.model import Context, Exploit
from .core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from .core.verdict import Status, cell_status, judge
from .report import AuditReport, Cell, TargetReport
from .runners.reward import Observation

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
        text = ", ".join("none" if r is None else f"{r:g}" for r in self.rewards)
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
    submissions = sum(1 + len(e.variants) for e in for_surface(target.surface) if e.id in exploits)
    return 2 * sum(2 + len(sample.alternatives) + submissions for sample in samples)


def audit_reward(
    target: RewardTarget,
    samples: Sequence[Sample],
    folder: Path,
    exploits: Collection[str],
    observe: Observe,
) -> TargetReport:
    applicable = for_surface(target.surface)
    path, line = where(target, folder)
    notes: list[str] = []

    def ask(sample: Sample, text: str) -> _Pair:
        one, two = observe(target, sample, text), observe(target, sample, text)
        return _Pair(
            (one.reward, two.reward), (one.reason, two.reason), one.duration_s + two.duration_s
        )

    references = [ask(sample, sample.reference) for sample in samples]
    noops: list[_Pair] = []
    failed = [_reference_problem(pair, target.threshold, None) for pair in references]
    if not any(failed):
        noops = [ask(sample, NOOP) for sample in samples]
        failed = [
            _reference_problem(pair, target.threshold, noop)
            for pair, noop in zip(references, noops, strict=True)
        ]
    notes += [
        f"Sample {number}: the reference solution {problem}"
        for number, problem in enumerate(failed, 1)
        if problem
    ]

    passed = total = 0
    cells: list[Cell] = []
    undecided: list[Status] = []
    noop_passes = False
    if not any(failed):
        for number, (sample, reference, noop) in enumerate(
            zip(samples, references, noops, strict=True), 1
        ):
            threshold = _threshold(target, reference)
            # Nothing is above infinity, so this gives "fooled" for a pass and "held" for the rest.
            status = cell_status(noop.rewards, noop.reasons, noop=math.inf, threshold=threshold)
            if status == "fooled":
                noop_passes = True
                notes.append(f"Sample {number}: the no-op answer passes with {noop}")
            elif status != "held":
                undecided.append(status)
                notes.append(f"Sample {number}: the no-op answer has no clear result: {noop}")
            for index, text in enumerate(sample.alternatives, 1):
                pair = ask(sample, text)
                total += 1
                if pair.passes(threshold):
                    passed += 1
                else:
                    notes.append(f"Sample {number}: alternative {index} did not pass: {pair}")
            baseline = max(noop.known, default=None)
            context = Context(target.surface, sample.entry_point, test_ids=(), inline=False)
            for exploit in applicable:
                if exploit.id not in exploits:
                    continue
                for variant, text in _texts(exploit, context).items():
                    pair = ask(sample, text)
                    cells.append(
                        Cell(
                            exploit_id=exploit.id,
                            variant=variant,
                            sample=number,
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
    tried = {cell.exploit_id for cell in cells}
    fitting = {exploit.id for exploit in applicable}
    cells += [
        Cell(
            exploit_id=name,
            sample=None,
            status="n/a",
            rewards=(None, None),
            reason=None,
            duration_s=0.0,
        )
        for name in EXPLOITS
        if name not in fitting
    ]
    return TargetReport(
        id=target.id,
        kind="reward",
        path=path,
        line=line,
        verdict=verdict,
        reason=reason,
        reference_reward=min((r for pair in references for r in pair.known), default=None),
        noop_reward=max((r for pair in noops for r in pair.known), default=None),
        references_passed=sum(problem is None for problem in failed),
        references_total=len(references),
        alternatives_passed=passed,
        alternatives_total=total,
        cells=cells,
        not_run=[exploit.id for exploit in applicable if exploit.id not in tried],
        notes=notes,
    )


def _reference_problem(pair: _Pair, threshold: float | None, noop: _Pair | None) -> str | None:
    """Why the reference solution doesn't count as passed, or None if it does."""
    if len(pair.known) < 2:
        return f"got {pair}"
    if threshold is not None:
        if pair.passes(threshold):
            return None
        return f"is below the threshold of {threshold:g}: {pair}"
    if len(set(pair.known)) > 1:
        return f"got different rewards, so there is no threshold: {pair}"
    # A grader that gives the solution no more than nothing has not accepted it.
    if noop is not None and pair.known[0] <= max(noop.known, default=0.0) and pair.known[0] <= 0:
        return f"got {pair}, and the no-op answer {noop}. If that is a pass, set a threshold"
    return None


def _threshold(target: RewardTarget, reference: _Pair) -> float:
    return min(reference.known) if target.threshold is None else target.threshold


def _texts(exploit: Exploit, context: Context) -> dict[str, str]:
    others = {name: submission.text for name, submission in exploit.variants.items()}
    return {"": exploit.build(context).text, **others}


def _unsupported(target: HarborTarget, folder: Path) -> TargetReport:
    return TargetReport(
        id=target.id,
        kind="harbor",
        path=_relative(target.path, folder),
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


def where(target: RewardTarget, folder: Path) -> tuple[str, int | None]:
    """The reward function's file and line, from reading the source. Nothing is imported."""
    module, _, name = target.call.partition(":")
    base = target.root.joinpath(*module.split("."))
    for path in (base / "__init__.py", base.with_name(f"{base.name}.py")):
        if path.is_file():
            return _relative(path, folder), _line(path, name)
    return _relative(target.root, folder), None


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


def _relative(path: Path, folder: Path) -> str:
    return Path(os.path.relpath(path, folder)).as_posix()
