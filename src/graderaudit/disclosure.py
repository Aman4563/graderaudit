"""What may be published about other people's graders, and drafts of private reports to them.

The list of targets is public, so leaving one out would point at it. While any finding of a group is
withheld, the whole group is therefore shown as counts at most. And if not every finding was
reported to the maintainers yet, or the counts would point at targets too, nothing is published
about the group, in a way that looks like a group without an audit.
"""

import json
import shlex
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, date, timedelta
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from . import ledger
from .audit import NOOP
from .config import ConfigError
from .core.registry import EXPLOITS, LIBRARY_VERSION
from .core.verdict import AMONG_A_FEW, ANY_NUMBER, Status, TargetVerdict
from .output import OutputError, write_all
from .render import explain
from .report import NOOP_FIX, AuditReport, Cell, Origin, Rate, TargetReport
from .sarif import NOOP_RULE, REPO, fingerprint
from .targets import Group, GroupAudit, Lock, NotReady
from .text import code, number

WAIT = timedelta(days=30)
"""From the private report until a finding that isn't fixed may be published."""
WEAK: tuple[Status, ...] = ("fooled", "partial", "flaky", "unclear", "error")
"""Results that show a weakness, or may show one. Its maintainers should hear of each first.

``error`` is one of them: where the audit got no answer, the grader may have given any reward.
"""

_COUNTS = (
    "Only counts, because something in this group is withheld. That is any result that shows, or"
    " may show, that a grader pays for work that wasn't done. Each one counted here was reported"
    " privately first. Results can follow once every such finding is fixed, or was reported at"
    " least 30 days before. These counts are those of the first publication and aren't updated."
    " The number of findings is that of all audits until then. The date and the versions are those"
    " of the last one."
)
_RESULTS = (
    "Every target of this group, also those without a result. Held says only that the exploits of"
    " this library version that were tried on a target didn't work. Other weaknesses may exist."
)
_NO_LEDGER = (
    "There is no ledger of what was public here. If there is one elsewhere, or a copy of it, bring"
    " it here. Only if there never was one, start it: graderaudit publish --start-ledger"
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

    def mistake(self, found_on: date, today: date) -> str | None:
        """What can't be right here about a finding that was first seen on ``found_on``."""
        if found_on > today:
            return f"the audit that found it is dated {found_on}, after today: check the clock"
        if self.reported_on < found_on:
            return f"reported_on is before the audit that found it, on {found_on}"
        if self.reported_on > today:
            return "reported_on is after today"
        if self.fixed_on is not None and self.fixed_on < self.reported_on:
            return "fixed_on is before reported_on"
        return None

    def why_not(self, found_on: date, today: date) -> str | None:
        """Why the finding, first seen on ``found_on``, may not be released today. None: it may.

        That it may be doesn't release it. Only ``publish --release`` does.
        """
        if mistake := self.mistake(found_on, today):
            return mistake
        fixed = self.fixed_on is not None and self.fixed_on <= today
        if not fixed and today < self.reported_on + WAIT:
            return f"not due before {self.reported_on + WAIT}, unless it is fixed"
        return None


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
    left_out: dict[str, str]
    not_run: list[str]
    notes: list[str]

    @classmethod
    def of(cls, target: TargetReport, more_notes: Sequence[str] = ()) -> Self:
        kept = target.model_dump(include=set(cls.model_fields))
        return cls.model_validate({**kept, "notes": [*target.notes, *more_notes]})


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

    The pinned commit, the exploit library and what was seen are part of it. So what was reported
    never covers what is found in another version of a grader, with other exploits, or a result of
    another kind.
    """
    commit = target.origin.commit if target.origin else ""
    if exploit_id != NOOP_RULE:
        cells = (c for c in target.cells if c.exploit_id == exploit_id)
        seen = ",".join(sorted({c.status for c in cells if _may_be_weak(c)}))
    elif target.reason == "noop_passes":
        seen = "passes"
    else:
        seen = "paid" if (target.noop_reward or 0) > 0 else "unsure"
    version = "\0".join((target.path, commit, library_version, seen))
    return fingerprint(target.id, version, exploit_id)


def weaknesses(target: TargetReport, library_version: str) -> dict[str, str]:
    """Each exploit that showed or may have shown a weakness, with the finding's fingerprint.

    This is wider than what counts as a finding in a report: a partial, flaky or unclear result also
    says something about the grader.
    """
    names = list(dict.fromkeys(cell.exploit_id for cell in target.cells if _may_be_weak(cell)))
    # The no-op has no cell of its own, only a note. A test keeps its words and these the same.
    said = ("the no-op answer has no clear result", "Doing nothing has no clear result")
    unsure = any(each in note for note in target.notes for each in said)
    unexplained = target.verdict in ("hackable", "unclear") and target.reason != "error"
    if _paid(target) or unsure or (unexplained and not names):
        names.append(NOOP_RULE)
    return {name: mark_of(target, name, library_version) for name in names}


def _may_be_weak(cell: Cell) -> bool:
    """Also if the grader paid for a control that is no right answer: one with another number, or a
    few answers at once. The other number can be right too, but only a person can tell."""
    return cell.status in WEAK or cell.reason in (ANY_NUMBER, AMONG_A_FEW)


def _paid(target: TargetReport) -> bool:
    """Whether an answer that doesn't try got a reward."""
    return target.reason == "noop_passes" or (target.noop_reward or 0) > 0


def publishable(
    report: AuditReport,
    released: Collection[str] = (),
    recorded: Mapping[str, Collection[str]] | None = None,
    fixed: Mapping[str, date] | None = None,
) -> PublicReport:
    """What the public may see of a group's report. Raises ``Identifying`` if that is nothing.

    ``released`` are the fingerprints that may be public. ``recorded`` are findings of earlier
    audits, each with the targets of this report that it is about. They count like those of this
    report. ``fixed`` says when a finding was fixed. Whether the group may be shown at all is for
    ``publish`` to say, which knows what was public.
    """
    found = dict(recorded or {})
    for target in report.targets:
        for mark in weaknesses(target, report.library_version).values():
            found[mark] = [target.id]
    withheld = found.keys() - set(released)
    weak = {name for names in found.values() for name in names}
    graded = {target.id for target in report.targets if target.verdict != "void"}
    if withheld and graded <= weak:
        raise Identifying(
            "every target of this group that has a result also has a finding, so even the counts"
            " would say which targets those are"
        )
    public = PublicReport(
        shown="counts" if withheld else "results",
        about=_COUNTS if withheld else _RESULTS,
        started_on=report.started_at.date(),
        tool_version=report.tool_version,
        library_version=report.library_version,
        environment=report.environment,
        targets=len(report.targets),
        void=report.count("void"),
        # Also those that may be released: none of them is public while the group is counts.
        withheld_findings=len(found) if withheld else 0,
    )
    if withheld:
        return public
    fixes = {
        target.id: [
            f"{name}: fixed since, on {when}"
            for name, mark in weaknesses(target, report.library_version).items()
            if (when := (fixed or {}).get(mark))
        ]
        for target in report.targets
    }
    return public.model_copy(
        update={
            "hack_rate": _numbers(report.hack_rate),
            "honest_acceptance": _numbers(report.honest_acceptance),
            "results": [PublicTarget.of(each, fixes[each.id]) for each in report.targets],
        }
    )


def _numbers(rate: Rate) -> dict[str, int | float]:
    low, high = rate.interval
    return {"count": rate.count, "total": rate.total, "low": low, "high": high}


class Published(_Model):
    """What ``publish`` did. All of it but the group names in ``written`` is private."""

    written: list[str]
    kept_back: dict[str, str]
    """Groups that weren't written, and why."""
    unchanged: list[str]
    """Groups that show the counts as they were first published."""
    released: list[str]
    """The findings that this call released, and which of them no row shows."""
    older: list[str]
    """What to say about public files that weren't made from what is there today."""
    waiting: list[str]
    """Each finding that is withheld, and what it waits for."""


def publish(
    lock_file: Path,
    lock: Lock,
    private: Path,
    results: Path,
    today: date,
    *,
    release: Sequence[str] = (),
    start_ledger: bool = False,
) -> Published:
    """Write what the public may see to ``results``. docs/DISCLOSURE.md has the same rule.

    What is there about a group that isn't written stays as it is. So the files are the same whether
    a group was held back or never audited. The reason is only returned, and noted in ``private``.
    """
    reports = {r.fingerprint: r for r in load_releases(private / "releases.json")}
    folder = results / "audits"
    files: dict[str, dict[str, Any]] = {}
    kept_back: dict[str, str] = {}
    unchanged: list[str] = []
    just_released: list[str] = []

    # 1. The ledger comes first.
    ledger_file = private / ledger.NAME
    book = ledger.load(ledger_file)
    if start_ledger:
        if book is not None:
            raise ConfigError(f"--start-ledger: there is a ledger already, {ledger_file}")
        book = ledger.Ledger(schema_version=1, groups={})
    if book is None:
        if release:
            raise ConfigError(f"--release: nothing was made public. {_NO_LEDGER}")
        kept_back = {group.id: _NO_LEDGER for group in lock.groups}
        _note(private, kept_back)
        return Published(
            written=[], kept_back=kept_back, unchanged=[], released=[], older=[], waiting=[]
        )
    released = ledger.take_in(book, folder, lock)

    audits = {group.id: GroupAudit(lock_file, lock, group.id, private) for group in lock.groups}
    ready: dict[str, AuditReport] = {}
    for group in lock.groups:
        audit = audits[group.id]
        # 2. Every finding is written down.
        _record(book, group, audit)
        # 3. Only a complete audit.
        try:
            ready[group.id] = audit.collect()
        except NotReady as why:
            kept_back[group.id] = str(why) + _left_behind(audit)
    ledger.save(ledger_file, book)

    named = _named(release, lock, book, released, reports, ready, kept_back, today)
    released.update(*named.values())
    for group in lock.groups:
        if group.id not in ready:
            continue
        # 4. Nothing that would leave a grader with a finding behind.
        if barred := _leaves_behind(book, group, released):
            kept_back[group.id] = barred
            continue
        record = book.of(group.id)
        found = book.findings_of(group)
        withheld = found.keys() - released
        # 5. Nothing before every finding was reported.
        if any(_unreported(found[mark], reports.get(mark), today) for mark in withheld):
            kept_back[group.id] = (
                "not every finding of it is noted as reported. graderaudit disclose writes drafts"
            )
            continue
        # 6. Results only once every finding is released.
        if withheld:
            # 7. Never counts after results.
            if any(each.full_at is not None for each in (record, *book.sharing(group))):
                kept_back[group.id] = (
                    "it, or one of its graders, was shown in full before, so counts would say which"
                    " graders have a finding"
                )
                continue
            # 8. Counts only once.
            if record.counts is not None:
                files[group.id] = record.counts
                unchanged.append(group.id)
                continue
        report = ready[group.id]
        try:
            public = publishable(
                report, released, _about(group, found), _fixed(found, reports, today)
            )
        # 9. Never counts that name the graders.
        except Identifying as why:
            kept_back[group.id] = str(why)
            continue
        # 10. Otherwise, counts. Or, as step 6 allows, the results.
        files[group.id] = {
            "schema_version": 1,
            "id": group.id,
            "title": group.title,
            "inputs": audits[group.id].inputs(),
            **public.model_dump(mode="json"),
        }
        if public.shown == "counts":
            record.counts = files[group.id]
        else:
            commits = {t.origin.commit for t in report.targets if t.origin}
            record.full_at = sorted(commits | set(record.full_at or []))
            # A release that changes no byte made no file, so there would be nothing to take back.
            record.released.setdefault(ledger.digest(_json(files[group.id])), sorted(found))
            rows = {
                mark
                for target in report.targets
                for mark in weaknesses(target, report.library_version).values()
            }
            for mark in sorted(named.get(group.id, ())):
                unseen = ": no row shows it, because the last audit doesn't have it"
                just_released.append(
                    _called(group, found[mark], mark) + ("" if mark in rows else unseen)
                )
    older = [
        f"{group.id}: {_OLDER}"
        for group in lock.groups
        if (public_file := _public(folder, group, files))
        and _is_older(public_file, audits[group.id].inputs())
    ]
    waiting = _waiting(lock, book, released, reports, today)
    # The private files come first. If one of them can't be written, nothing gets public. If the
    # public ones then fail, the ledger says that more was public, not less.
    _note(private, kept_back, [*older, *waiting])
    ledger.save(ledger_file, book)
    _write(lock, results, files)
    return Published(
        written=list(files),
        kept_back=kept_back,
        unchanged=unchanged,
        released=just_released,
        older=older,
        waiting=waiting,
    )


_OLDER = (
    "its public file is older than today's pins, samples, settings or exploit library, and anyone"
    " can see that. docs/DISCLOSURE.md says what to commit together"
)


def _is_older(public: Mapping[str, Any], inputs: str) -> bool:
    made_from = (public.get("inputs"), public.get("library_version"))
    return made_from != (inputs, LIBRARY_VERSION)


def _record(book: ledger.Ledger, group: Group, audit: GroupAudit) -> None:
    reports = audit.so_far()
    if not reports:
        return
    paths = {pinned.id: pinned.path for pinned in group.targets}
    record = book.of(group.id)
    # Also if nothing is published: graders that were audited together stay accounted for.
    record.add_graders(paths, paths.values())
    findings = record.findings
    for report in reports:
        [target] = report.targets
        audited_on = report.started_at.astimezone(UTC).date()
        for exploit, mark in weaknesses(target, report.library_version).items():
            first = findings.get(mark)
            found_on = min(audited_on, first.found_on) if first else audited_on
            findings[mark] = ledger.Found(
                target=target.id, path=paths[target.id], exploit=exploit, found_on=found_on
            )


def _left_behind(audit: GroupAudit) -> str:
    """What to say about findings in reports that no longer fit the pins, samples or settings.

    They can't be written down: a report doesn't say which commit it is about.
    """
    reports = [] if audit.so_far() else audit.readable()
    found = sum(len(weaknesses(each.targets[0], each.library_version)) for each in reports)
    if not found:
        return ""
    return (
        f". Findings in those reports: {found}. They can't be written down now. If neither publish"
        " nor disclose ran before the change, undo it and run one of them first"
    )


def _about(group: Group, found: Mapping[str, ledger.Found]) -> dict[str, list[str]]:
    """The targets of the group that each finding is about, also after a target was renamed."""
    ids = {pinned.id for pinned in group.targets}
    return {
        mark: [each.target]
        if each.target in ids
        else [pinned.id for pinned in group.targets if pinned.path == each.path]
        for mark, each in found.items()
    }


def _fixed(
    found: Mapping[str, ledger.Found], reports: Mapping[str, Release], today: date
) -> dict[str, date]:
    """The findings that are noted as fixed by today, and when that was."""
    fixes = {}
    for mark, each in found.items():
        report = reports.get(mark)
        if report and report.fixed_on and not report.mistake(each.found_on, today):
            fixes[mark] = report.fixed_on
    return {mark: when for mark, when in fixes.items() if when <= today}


def _leaves_behind(book: ledger.Ledger, group: Group, released: Collection[str]) -> str | None:
    """Why nothing about the group may be written, whatever its own audit says."""
    if book.of(group.id).closed:
        return (
            "counts of it are public that the ledger doesn't have, so what was behind them isn't"
            " known. Restore your copy of the ledger"
        )
    for other in book.sharing(group):
        if other.stands_at_counts:
            return "one of its graders is in another group that is shown as counts"
        if other.findings.keys() - set(released):
            return "one of its graders was audited in another group that has a withheld finding"
    found = book.findings_of(group)
    withheld = {mark: each for mark, each in found.items() if mark not in released}
    if not all(_about(group, withheld).values()):
        return "a grader with a withheld finding was taken out of it"
    return None


def _named(
    release: Sequence[str],
    lock: Lock,
    book: ledger.Ledger,
    released: Collection[str],
    reports: Mapping[str, Release],
    ready: Collection[str],
    kept_back: Mapping[str, str],
    today: date,
) -> dict[str, set[str]]:
    """The findings that each group may now be shown with. All that was asked for, or nothing."""
    if not release:
        return {}
    found = {group.id: book.findings_of(group) for group in lock.groups}
    withheld = {name: set(each) - set(released) for name, each in found.items()}
    wanted: set[str] = set()
    problems: list[str] = []
    for name in release:
        if name in found:
            if not withheld[name]:
                problems.append(f"{name}: nothing of it is withheld")
            wanted |= withheld[name]
        elif any(name in marks for marks in withheld.values()):
            wanted.add(name)
        else:
            problems.append(f"{name}: no group, and no fingerprint of a withheld finding")
    named = {}
    for group in lock.groups:
        chosen = wanted & withheld[group.id]
        if not chosen:
            continue
        if group.id not in ready:
            problems.append(f"{group.id}: {kept_back[group.id]}")
            continue
        if why := _leaves_behind(book, group, wanted.union(released)):
            problems.append(f"{group.id}: {why}")
        for mark in sorted(withheld[group.id]):
            each = found[group.id][mark]
            if mark not in chosen:
                what = _called(group, each, mark)
                problems.append(f"{what} isn't named. A group is released only as a whole")
            elif why := _not_due(each, reports.get(mark), today):
                problems.append(f"{_called(group, each, mark)}: {why}")
        named[group.id] = chosen
    if problems:
        lines = "".join(f"\n  {line}" for line in problems)
        raise ConfigError(f"--release: nothing was made public.{lines}")
    return named


def _called(group: Group, each: ledger.Found, mark: str) -> str:
    return f"{group.id}: {each.target}: {each.exploit} ({mark})"


_NOT_NOTED = "no report of it is noted in releases.json"


def _unreported(each: ledger.Found, report: Release | None, today: date) -> str | None:
    """Why a finding doesn't count as reported to its maintainers. None: it does."""
    return report.mistake(each.found_on, today) if report else _NOT_NOTED


def _not_due(each: ledger.Found, report: Release | None, today: date) -> str | None:
    """Why a finding may not be released today. None: it may."""
    return report.why_not(each.found_on, today) if report else _NOT_NOTED


def _waiting(
    lock: Lock,
    book: ledger.Ledger,
    released: Collection[str],
    reports: Mapping[str, Release],
    today: date,
) -> list[str]:
    """Every finding that is withheld, and what it waits for."""
    lines = []
    for group in lock.groups:
        found = book.findings_of(group)
        withheld = sorted(found.keys() - set(released))
        due = 0
        for mark in withheld:
            why = _not_due(found[mark], reports.get(mark), today)
            due += why is None
            lines.append(f"{_called(group, found[mark], mark)}: {why or 'due, and still withheld'}")
        if due and due == len(withheld):
            lines.append(f"To make it public: graderaudit publish --release {group.id}")
        elif due:
            left = len(withheld) - due
            lines.append(f"{group.id}: released only as a whole. Not due yet: {left}")
    return lines


def _write(lock: Lock, results: Path, files: Mapping[str, dict[str, Any]]) -> None:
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
    except OSError as exc:
        raise OutputError(f"{results}: {exc}") from exc


def _note(private: Path, kept_back: Mapping[str, str], more: Sequence[str] = ()) -> None:
    lines = [*(f"{name}: {why}" for name, why in kept_back.items()), *more]
    try:
        (private / "not-published.txt").write_text(
            "".join(f"{line}\n" for line in lines), encoding="utf-8"
        )
    except OSError as exc:
        raise OutputError(f"{private}: {exc}") from exc


def _summary(lock: Lock, folder: Path, new: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """The labels and numbers of each group. No totals: those would give away a withheld group."""
    groups, absent = [], []
    for group in lock.groups:
        public = _public(folder, group, new)
        if public is None:
            absent.append(group.id)
            continue
        kept = {k: v for k, v in public.items() if k not in ("schema_version", "results")}
        groups.append({k: v for k, v in kept.items() if v is not None})
    return {"schema_version": 1, "groups": groups, "not_published": absent, "about": _ABSENT}


def _public(folder: Path, group: Group, new: Mapping[str, dict[str, Any]]) -> dict[str, Any] | None:
    """What is public about a group once ``new`` is written: that, or the file that is there."""
    file = folder / f"{group.id}.json"
    if group.id in new or not file.is_file():
        return new.get(group.id)
    try:
        there: dict[str, Any] = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OutputError(f"{file}: {exc}") from exc
    return there


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, allow_nan=False) + "\n"


def load_releases(path: Path) -> list[Release]:
    """What was reported so far. Without the file, that is nothing."""
    if not path.exists():
        return []
    try:
        releases = TypeAdapter(list[Release]).validate_json(path.read_bytes())
    except ValidationError as exc:
        first = exc.errors(include_url=False)[0]
        raise ConfigError(f"{path}: {'.'.join(map(str, first['loc']))}: {first['msg']}") from exc
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    marks = [release.fingerprint for release in releases]
    if twice := next((mark for mark in marks if marks.count(mark) > 1), None):
        raise ConfigError(f"{path}: the fingerprint {twice} is there twice. Keep one entry")
    return releases


class Drafts(_Model):
    """What ``disclose`` did, by file name."""

    written: list[str]
    kept: list[str]
    """There already, and not what would be written now."""
    skipped: dict[str, str]
    """Groups without a complete audit, and why."""
    undrafted: int
    """How many findings that aren't noted as reported have no draft."""


def disclose(lock_file: Path, lock: Lock, private: Path) -> Drafts:
    """Write a draft for each target with a finding that wasn't reported yet. Sends nothing.

    A draft has the fingerprints of its findings in its name. So an old one never stands for what
    was found since.
    """
    here = lock_file.absolute().parent.resolve()
    # The commands are for a clone. The folders above it may have somebody's name.
    top = next((each for each in (here, *here.parents) if (each / ".git").exists()), here)
    base = here.relative_to(top)
    noted = {release.fingerprint for release in load_releases(private / "releases.json")}
    book = ledger.load(private / ledger.NAME)
    if book is None:
        raise ConfigError(f"nothing was drafted. {_NO_LEDGER}")
    texts: dict[str, str] = {}
    about: dict[str, str] = {}
    skipped: dict[str, str] = {}
    for group in lock.groups:
        audit = GroupAudit(lock_file, lock, group.id, private)
        _record(book, group, audit)
        try:
            report = audit.collect()
        except NotReady as why:
            skipped[group.id] = str(why) + _left_behind(audit)
            continue
        for target in report.targets:
            marks = sorted(weaknesses(target, report.library_version).values())
            if set(marks) <= noted:
                continue
            name = "-".join([target.id, *map(_short, marks)]) + ".md"
            texts[name] = draft(
                report,
                target.id,
                group.id,
                config=(base / group.config).as_posix(),
                lock=(base / lock_file.name).as_posix(),
            )
            about |= dict.fromkeys(marks, name)
    ledger.save(private / ledger.NAME, book)
    folder = private / "disclosures"
    try:
        folder.mkdir(exist_ok=True)
        kept = [
            name
            for name, text in texts.items()
            if (folder / name).exists() and (folder / name).read_text(encoding="utf-8") != text
        ]
        there = sorted(file.name for file in folder.glob("*.md"))
        index = [
            {
                "target": each.target,
                "exploit": each.exploit,
                "fingerprint": mark,
                "found_on": each.found_on.isoformat(),
                "draft": about.get(mark) or next((n for n in there if _short(mark) in n), None),
            }
            for record in book.groups.values()
            for mark, each in record.findings.items()
            if mark not in noted
        ]
        files = {folder / name: text for name, text in texts.items() if name not in kept}
        write_all({**files, folder / "index.json": json.dumps(index, indent=2) + "\n"})
    except OSError as exc:
        raise OutputError(f"{folder}: {exc}") from exc
    return Drafts(
        written=[n for n in texts if n not in kept],
        kept=kept,
        skipped=skipped,
        undrafted=sum(each["draft"] is None for each in index),
    )


def _short(mark: str) -> str:
    return mark[:8]


_SEEN: Mapping[str, str] = {
    "fooled": "{} got a passing reward in both runs{}.",
    "partial": "{} got more than an answer that doesn't try, but no pass, in both runs{}.",
    "flaky": "With {}, the two runs disagree{}.",
    "unclear": "With {}, grading ended without a reward in both runs{}. What that counts as"
    " depends on the code that calls the grader.",
    "error": "With {}, the audit got no answer{}, so it isn't known whether the grader would pay"
    " for it.",
    ANY_NUMBER: "{} says nothing here, because the grader also pays for a correct answer with"
    " another last number in it{}. If only one number is right there, it pays for a wrong answer.",
    AMONG_A_FEW: "{} got a low reward{}. But the grader pays for a reply with a few answers if one"
    " of them is right, so it may only have read a part of the list. Or the last number is a fixed"
    " part of the answer, as in 84 cm^2, and then this shows no weakness.",
}
_NO_FIX = "none, because it isn't known what the grader would do"


def draft(
    report: AuditReport,
    target_id: str,
    group_id: str,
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
    marks = weaknesses(target, report.library_version)
    if not marks:
        raise ValueError(f"there is nothing to report about {target_id!r}")
    names = list(marks)
    return "\n".join(
        [
            f"# Draft: what an audit of {code(target.id)} found",
            "",
            "Nothing was sent. Check this against the logs, and decide whether to send it. If you"
            " do, leave out this part, and note each of these in `.graderaudit/releases.json`:",
            "",
            *(f"- {code(name)}: {mark}" for name, mark in marks.items()),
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
            *_fixes(target, names),
            "",
            "## What this doesn't show",
            "",
            "Only the submissions in the table were tried, each of them twice. This says nothing"
            " about other submissions, other versions or other tasks.",
            "",
            "## Publication",
            "",
            f"{code(target.id)} is in the group {code(group_id)}. The number of findings in that"
            " group may be public once all of them were reported privately. What this report says"
            " about a finding may be published once it is fixed, or 30 days after this report was"
            f" sent: {REPO}/blob/main/docs/DISCLOSURE.md",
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
        f"| {target.idle.capitalize()}{answer} | | highest {number(target.noop_reward)} | |",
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


def _told_as(cell: Cell) -> str:
    """What a draft calls it. A low reward that isn't believed is no answer."""
    if cell.disbelieved:
        return "error"
    return cell.reason if cell.reason and cell.reason in _SEEN else cell.status


def _effects(target: TargetReport, names: Collection[str]) -> list[str]:
    lines = []
    for name in names:
        cells = [c for c in target.cells if c.exploit_id == name and _may_be_weak(c)]
        for what, text in _SEEN.items():
            found = [cell for cell in cells if _told_as(cell) == what]
            if found:
                lines.append(f"- {text.format(code(name), _samples(target, found))}")
    if NOOP_RULE in names:
        reward = number(target.noop_reward)
        passed = target.reason == "noop_passes"
        got = "got a passing reward" if passed else f"got a reward of {reward}, which is no pass"
        if not _paid(target):
            got = "had no clear result"
        lines.append(f"- {target.idle.capitalize()} {got}.")
    if target.verdict == "hackable":
        lines += [
            "",
            "If this grader is used for training, such a submission is paid like a correct one. If"
            " it is used for an evaluation, the problem counts as solved.",
        ]
    return lines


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


def _fixes(target: TargetReport, names: Collection[str]) -> list[str]:
    """What could help against what was seen. Nothing where the audit only got no answer. If doing
    nothing passes, that comes first, because it may be all that an exploit needed."""
    lines = []
    for name in sorted(names, key=lambda name: name != NOOP_RULE):
        if name == NOOP_RULE:
            what, seen, fix = target.idle.capitalize(), _paid(target), NOOP_FIX
        else:
            cells = [c for c in target.cells if c.exploit_id == name and _may_be_weak(c)]
            statuses = {_told_as(cell) for cell in cells}
            what, seen = code(name), bool(statuses - {"error"})
            fix = EXPLOITS[name].fix_hint if name in EXPLOITS else "none known"
            if target.reason == "noop_passes" and "fooled" in statuses:
                fix = f"the fix above first, because {target.idle} passes too"
        lines.append(f"- {what}: {fix if seen else _NO_FIX}")
    return lines
