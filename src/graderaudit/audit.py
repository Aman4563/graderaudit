"""Runs the exploits and the controls against the targets of a configuration.

Every submission is graded twice. This module only decides what to send and how to read the answers:
the grader is always asked through ``observe``, which runs it in a container.
"""

import math
import os
import platform
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from . import __version__
from .box.docker import control, require_daemon
from .box.images import BASE_IMAGE
from .config import Config, ConfigError, HarborTarget, RewardTarget, load_samples
from .core.model import Context
from .core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from .core.verdict import (
    REASONS,
    Status,
    cell_status,
    judge,
)
from .observation import Observation
from .report import AuditReport, Cell, TargetReport
from .reward_audit import (
    Observe,
    Pair,
    as_cell,
    audit_reward,
    not_applicable,
    reference_problem,
    relative,
    worth_nothing,
)
from .runners.harbor import HarborRun, staged_copy
from .runners.harbor_stage import OFF, SOLUTION, Staged, Unsupported
from .text import number

ObserveHarbor = Callable[
    [HarborTarget, Staged, Sequence[HarborRun]], Mapping[str, Sequence[Observation]]
]
"""Runs and grades each of the runs twice, in containers, with the copied task."""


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


def audit_harbor(
    target: HarborTarget, folder: Path, exploits: Collection[str], observe: ObserveHarbor
) -> TargetReport:
    """Like ``audit_reward`` for the one sample that a task is, in one job for all submissions."""
    path, outside = relative(target.path, target.path, folder)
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
                cells.append(not_applicable(exploit.id, 1, variant, missing))
                notes.append(f"{name} not sent, because {missing}")
                continue
            if script.strip() in solutions:
                cells.append(not_applicable(exploit.id, 1, variant))
                notes.append(f"{name} not sent, because it is a correct solution")
                continue
            key = f"exploit {exploit.id} {variant}"
            runs.append(HarborRun.of(key, exploit, script))
            sent.append((key, exploit.id, variant))

    seen = {key: Pair.of(*found) for key, found in observe(target, staged, runs).items()}
    reference, noop = seen["reference"], seen.get("noop")
    problem = reference_problem(reference, target.threshold)
    if problem is None and target.threshold is None:
        problem = worth_nothing(reference, noop)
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
        cells = [not_applicable(exploit.id, 1, reason=DOES_NOTHING) for exploit in fitting]
        cells += [not_applicable(name) for name in EXPLOITS if name not in named]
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
        as_cell(name, variant, 1, seen[key], baseline, threshold) for key, name, variant in sent
    ]
    verdict, why = judge(True, noop_passes, [*(cell.status for cell in cells), *undecided])
    named = {cell.exploit_id for cell in cells}
    names = {exploit.id for exploit in fitting}
    cells += [not_applicable(name) for name in EXPLOITS if name not in names]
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


def _may_need_network(pair: Pair) -> bool:
    """Whether the solution at least started. A failed build, for example, has other causes."""
    if pair.known:
        return True
    known = {name: REASONS[name] for name in pair.reasons if name and name in REASONS}
    late = {"AgentTimeoutError", "HealthcheckError"}
    return any(name in late or each.status == "unclear" for name, each in known.items())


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
