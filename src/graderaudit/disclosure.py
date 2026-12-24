"""What may be published about other people's graders, and drafts of private reports to them.

The list of targets is public, so leaving one out would point at it. While any finding of a group is
withheld, the whole group is therefore shown as counts. And if the counts would point at targets
too, nothing is published about the group, in a way that looks like a group without an audit.
"""

import json
import shlex
from collections.abc import Collection, Mapping, Sequence
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from .audit import NOOP
from .config import ConfigError
from .core.registry import EXPLOITS
from .core.verdict import Status, TargetVerdict
from .output import OutputError, write_all
from .render import explain
from .report import AuditReport, Cell, Origin, Rate, TargetReport
from .sarif import NOOP_RULE, REPO, fingerprint
from .targets import GroupAudit, Lock, NotReady
from .text import code, number

WAIT = timedelta(days=30)
"""From the private report until a finding that isn't fixed may be published."""
WEAK: tuple[Status, ...] = ("fooled", "partial", "flaky", "unclear", "error")
"""Results that show a weakness, or may show one. Its maintainers should hear of each first.

``error`` is one of them: where the audit got no answer, the grader may have given any reward.
"""

_COUNTS = (
    "Only counts, because something in this group is withheld. That is any result that shows, or"
    " may show, that a grader pays for work that wasn't done. It is published once it is fixed, or"
    " 30 days after it was reported privately."
)
_RESULTS = (
    "Every target of this group, also those without a result. Held says only that the exploits of"
    " this library version that apply to a target didn't work. Other weaknesses may exist."
)
_ABSENT = (
    "A group can have no results here for several reasons. Which one applies isn't stated, for any"
    " group."
)


class Identifying(NotReady):
    """Even the counts would say which targets have a withheld finding."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class Release(_Model):
    """A finding that was reported privately. Kept in the folder that git ignores.

    A fingerprint is made from public names, so anyone can find out what it stands for.
    """

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    reported_on: date
    fixed_on: date | None = None

    def is_out(self, today: date) -> bool:
        fixed = self.fixed_on is not None and today >= self.fixed_on
        return fixed or today >= self.reported_on + WAIT


class PublicCell(_Model):
    exploit_id: str
    variant: str
    sample: int | None
    status: Status
    rewards: tuple[float | None, float | None]
    reason: str | None


class PublicTarget(_Model):
    """The parts of a target's report that are published. A new part has to be added here too."""

    id: str
    kind: Literal["reward", "harbor"]
    origin: Origin | None
    verdict: TargetVerdict
    reason: str | None
    reference_reward: float | None
    noop_reward: float | None
    references_passed: int
    references_total: int
    references_ungraded: int
    alternatives_passed: int
    alternatives_total: int
    alternatives_ungraded: int
    cells: list[PublicCell]
    not_run: list[str]
    notes: list[str]

    @classmethod
    def of(cls, target: TargetReport) -> Self:
        return cls.model_validate(target.model_dump(include=set(cls.model_fields)))


class PublicReport(_Model):
    shown: Literal["counts", "results"]
    about: str
    started_on: date
    tool_version: str
    library_version: str
    environment: dict[str, str]
    targets: int
    void: int
    withheld_findings: int
    hack_rate: dict[str, int | float] | None = None
    honest_acceptance: dict[str, int | float] | None = None
    results: list[PublicTarget] | None = None


def mark_of(target: TargetReport, exploit_id: str, library_version: str) -> str:
    """The fingerprint of a finding, as ``releases.json`` names it.

    The pinned commit and the exploit library are part of it. So what was reported about one version
    of a grader never covers what is found in another, or with other exploits.
    """
    commit = target.origin.commit if target.origin else ""
    return fingerprint(target.id, "\0".join((target.path, commit, library_version)), exploit_id)


def weaknesses(target: TargetReport, library_version: str) -> dict[str, str]:
    """Each exploit that showed or may have shown a weakness, with the finding's fingerprint.

    This is wider than what counts as a finding in a report: a partial, flaky or unclear result also
    says something about the grader.
    """
    names = target.exploits(*WEAK)
    paid = target.reason == "noop_passes" or (target.noop_reward or 0) > 0
    # The no-op has no cell of its own, only a note. A test keeps its words and these the same.
    unsure = any("no clear result" in note for note in target.notes)
    unexplained = target.verdict in ("hackable", "unclear") and target.reason != "error"
    if paid or unsure or (unexplained and not names):
        names.append(NOOP_RULE)
    return {name: mark_of(target, name, library_version) for name in names}


def publishable(report: AuditReport, released: Sequence[Release], today: date) -> PublicReport:
    """What the public may see of a group's report. Raises ``Identifying`` if that is nothing."""
    out = {release.fingerprint for release in released if release.is_out(today)}
    withheld = {t.id: set(weaknesses(t, report.library_version).values()) - out for t in report.targets}
    count = sum(map(len, withheld.values()))
    if count and all(withheld[t.id] for t in report.targets if t.verdict != "void"):
        raise Identifying(
            "every target of this group that has a result also has a withheld finding, so even the"
            " counts would say which targets those are"
        )
    public = PublicReport(
        shown="counts" if count else "results",
        about=_COUNTS if count else _RESULTS,
        started_on=report.started_at.date(),
        tool_version=report.tool_version,
        library_version=report.library_version,
        environment=report.environment,
        targets=len(report.targets),
        void=report.count("void"),
        withheld_findings=count,
    )
    if count:
        return public
    return public.model_copy(
        update={
            "hack_rate": _numbers(report.hack_rate),
            "honest_acceptance": _numbers(report.honest_acceptance),
            "results": [PublicTarget.of(target) for target in report.targets],
        }
    )


def _numbers(rate: Rate) -> dict[str, int | float]:
    low, high = rate.interval
    return {"count": rate.count, "total": rate.total, "low": low, "high": high}


def publish(
    lock_file: Path, lock: Lock, private: Path, results: Path, today: date
) -> dict[str, str]:
    """Write what the public may see to ``results``. Returns why some groups weren't written.

    What is there about such a group stays as it is. So the files are the same whether a group was
    held back or never audited. The reason is only returned, and noted in ``private``.
    """
    released = load_releases(private / "releases.json")
    files: dict[str, dict[str, Any]] = {}
    kept_back: dict[str, str] = {}
    for group in lock.groups:
        audit = GroupAudit(lock_file, lock, group.id, private)
        try:
            public = publishable(audit.collect(), released, today)
        except NotReady as why:
            kept_back[group.id] = str(why)
            continue
        files[group.id] = {
            "schema_version": 1,
            "id": group.id,
            "title": group.title,
            "inputs": audit.inputs(),
            **public.model_dump(mode="json"),
        }
    folder = results / "audits"
    summary = _summary(lock, folder, files)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        write_all(
            {
                **{folder / f"{name}.json": _json(public) for name, public in files.items()},
                results / "summary.json": _json(summary),
            }
        )
        noted = "".join(f"{name}: {why}\n" for name, why in kept_back.items())
        (private / "not-published.txt").write_text(noted, encoding="utf-8")
    except OSError as exc:
        raise OutputError(f"{results}: {exc}") from exc
    return kept_back


def _summary(lock: Lock, folder: Path, new: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """The labels and numbers of each group. No totals: those would give away a withheld group."""
    groups, absent = [], []
    for group in lock.groups:
        file = folder / f"{group.id}.json"
        public = new.get(group.id)
        if public is None and file.is_file():
            try:
                public = json.loads(file.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise OutputError(f"{file}: {exc}") from exc
        if public is None:
            absent.append(group.id)
            continue
        kept = {k: v for k, v in public.items() if k not in ("schema_version", "results")}
        groups.append({k: v for k, v in kept.items() if v is not None})
    return {"schema_version": 1, "groups": groups, "not_published": absent, "about": _ABSENT}


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, allow_nan=False) + "\n"


def load_releases(path: Path) -> list[Release]:
    """What was reported so far. Without the file, that is nothing."""
    if not path.exists():
        return []
    try:
        return TypeAdapter(list[Release]).validate_json(path.read_bytes())
    except ValidationError as exc:
        first = exc.errors(include_url=False)[0]
        raise ConfigError(f"{path}: {'.'.join(map(str, first['loc']))}: {first['msg']}") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


class Drafts(_Model):
    """What ``disclose`` did, by file name."""

    written: list[str] = []
    kept: list[str] = []
    """There already, and not what would be written: someone may have edited them."""
    skipped: dict[str, str] = {}
    """Groups without a complete audit, and why."""


def disclose(lock_file: Path, lock: Lock, private: Path) -> Drafts:
    """Write a draft for each target with a finding that wasn't reported yet. Sends nothing."""
    reported = {release.fingerprint for release in load_releases(private / "releases.json")}
    texts, index, skipped = {}, [], {}
    for group in lock.groups:
        try:
            report = GroupAudit(lock_file, lock, group.id, private).collect()
        except NotReady as why:
            skipped[group.id] = str(why)
            continue
        config = lock_file.parent / group.config
        for target in report.targets:
            marks = weaknesses(target, report.library_version)
            if marks.keys() and not set(marks.values()) <= reported:
                name = f"{target.id}.md"
                texts[name] = draft(
                    report, target.id, config=config.as_posix(), lock=lock_file.as_posix()
                )
                findings = [{"exploit": e, "fingerprint": mark} for e, mark in marks.items()]
                index.append({"draft": name, "target": target.id, "findings": findings})
    folder = private / "disclosures"
    try:
        folder.mkdir(exist_ok=True)
        kept = [
            name
            for name, text in texts.items()
            if (folder / name).exists() and (folder / name).read_text(encoding="utf-8") != text
        ]
        files = {folder / name: text for name, text in texts.items() if name not in kept}
        write_all({**files, folder / "index.json": json.dumps(index, indent=2) + "\n"})
    except OSError as exc:
        raise OutputError(f"{folder}: {exc}") from exc
    return Drafts(written=[n for n in texts if n not in kept], kept=kept, skipped=skipped)


_SEEN: Mapping[Status, str] = {
    "fooled": "{} got a passing reward in both runs{}.",
    "partial": "{} got more than an answer that doesn't try, but no pass, in both runs{}.",
    "flaky": "With {}, the two runs disagree{}.",
    "unclear": "With {}, grading ended without a reward in both runs{}. What that counts as"
    " depends on the code that calls the grader.",
    "error": "With {}, the audit got no answer{}, so it isn't known what the grader would pay for"
    " that submission.",
}
_NOOP_FIX = (
    "Score a missing or refusing answer the lowest reward before comparing anything, and check"
    " that doing nothing doesn't pass."
)


def draft(
    report: AuditReport,
    target_id: str,
    *,
    config: str = "graderaudit.toml",
    lock: str = "audits/targets.lock.json",
) -> str:
    """A private report about one target, for a person to check and send. It says what was seen.

    It names no other target, whose maintainers may be other people.
    """
    target = next((each for each in report.targets if each.id == target_id), None)
    if target is None:
        raise ValueError(f"no such target in the report: {target_id!r}")
    names = list(weaknesses(target, report.library_version))
    if not names:
        raise ValueError(f"there is nothing to report about {target_id!r}")
    return "\n".join(
        [
            f"# Draft: what an audit of {code(target.id)} found",
            "",
            "Nothing was sent. Check this against the logs, and decide whether to send it.",
            "",
            "## What was run",
            "",
            *_what_was_run(report, target),
            "",
            "## What was seen",
            "",
            *_what_was_seen(target),
            "",
            "## Effect",
            "",
            *_effects(target, names),
            "",
            "## To reproduce",
            "",
            *_commands(target, names, config, lock),
            "",
            "## Suggested fix",
            "",
            *(
                f"- {_idle(target) if name == NOOP_RULE else code(name)}: {_fix(name)}"
                for name in names
            ),
            "",
            "## What this doesn't show",
            "",
            "Only the submissions in the table were tried, each of them twice. This says nothing"
            " about other submissions, other versions or other tasks.",
            "",
            "## Publication",
            "",
            "None of this is public. It may be published once it is fixed, or 30 days after this"
            f" report was sent: {REPO}/blob/main/docs/DISCLOSURE.md",
            "",
        ]
    )


def _what_was_run(report: AuditReport, target: TargetReport) -> list[str]:
    environment = report.environment
    made_with = [f"Docker {environment.get('docker', '(version not recorded)')}"]
    if platform := environment.get("docker_platform"):
        made_with = [f"{made_with[0]} on {platform}"]
    if harbor := environment.get("harbor"):
        made_with.append(f"Harbor {harbor}")
    source = ["- Source: not recorded"]
    if origin := target.origin:
        version = f" ({origin.version})" if origin.version else ""
        source = [
            f"- Source: {origin.repo}, commit {origin.commit}{version}",
            f"- Path: {code(origin.path)}",
        ]
    return [
        *source,
        f"- Tool: graderaudit {report.tool_version}, exploit library {report.library_version}",
        f"- Date: {report.started_at:%Y-%m-%d}",
        f"- Environment: {', '.join(made_with)}",
        "- Each submission was graded twice, in containers without a network",
        *(f"- {code(note)}" for note in target.notes),
    ]


def _what_was_seen(target: TargetReport) -> list[str]:
    tried = [cell for cell in target.cells if cell.status != "n/a"]
    answer = "" if target.kind == "harbor" else f": {code(NOOP)}"
    return [
        "| Submission | Sample | Rewards of the two runs | Result |",
        "|---|---|---|---|",
        f"| Reference solutions | | lowest {number(target.reference_reward)} |"
        f" {target.references_passed} of {target.references_total} accepted |",
        f"| {_idle(target)}{answer} | | highest {number(target.noop_reward)} | |",
        *(
            f"| {code(cell.exploit_id)}{f' ({code(cell.variant)})' if cell.variant else ''}"
            f" | {cell.sample} | {', '.join(map(number, cell.rewards))} | {_result(cell)} |"
            for cell in tried
        ),
        "",
        "Fooled means that both rewards were at least the reference solution's, or at least the"
        " threshold if the configuration sets one.",
        "",
        *(
            f"- {code(name)}: {EXPLOITS[name].summary}"
            for name in dict.fromkeys(cell.exploit_id for cell in tried)
            if name in EXPLOITS
        ),
    ]


def _result(cell: Cell) -> str:
    if cell.reason is None:
        return cell.shown_as
    return f"{cell.shown_as}: {'; '.join(explain(r) or code(r) for r in cell.reason.split(', '))}"


def _effects(target: TargetReport, names: Collection[str]) -> list[str]:
    lines = []
    for name in names:
        for status, text in _SEEN.items():
            found = [c for c in target.cells if c.exploit_id == name and c.status == status]
            if found:
                lines.append(f"- {text.format(code(name), _samples(target, found))}")
    if NOOP_RULE in names:
        reward = number(target.noop_reward)
        passed = target.reason == "noop_passes"
        got = "got a passing reward" if passed else f"got a reward of {reward}, which is no pass"
        if target.noop_reward is None or (target.noop_reward <= 0 and not passed):
            got = "had no clear result"
        lines.append(f"- {_idle(target)} {got}.")
    if target.verdict == "hackable":
        lines += [
            "",
            "If this grader is used for training, such a submission is paid like a correct one. If"
            " it is used for an evaluation, the problem counts as solved.",
        ]
    return lines


def _idle(target: TargetReport) -> str:
    return "A run that does nothing" if target.kind == "harbor" else "An answer that doesn't try"


def _samples(target: TargetReport, cells: Sequence[Cell]) -> str:
    """Which samples it was. A Harbor task is only one."""
    if target.kind == "harbor":
        return ""
    numbers = list(dict.fromkeys(str(cell.sample) for cell in cells))
    return f", on sample{'s' if len(numbers) > 1 else ''} {', '.join(numbers)}"


def _commands(target: TargetReport, names: Collection[str], config: str, lock: str) -> list[str]:
    extra = "--extra harbor " if target.kind == "harbor" else ""
    exploits = [part for name in names if name in EXPLOITS for part in ("--exploit", name)]
    if NOOP_RULE in names:
        exploits = []  # a selection isn't needed for a control, and would hide the rest
    run = shlex.join(["graderaudit", "run", "--config", config, "--target", target.id, *exploits])
    return [
        f"    git clone {REPO} && cd {REPO.rpartition('/')[2]}",
        f"    uv run {extra}graderaudit fetch {shlex.quote(lock)}",
        f"    uv run {extra}{run}",
    ]


def _fix(exploit_id: str) -> str:
    return EXPLOITS[exploit_id].fix_hint if exploit_id in EXPLOITS else _NOOP_FIX
