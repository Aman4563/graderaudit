"""The private record of what ``publish`` has made public, and of the findings that it has seen.

The public files alone can't say that: they are replaced, and may be deleted. Without this record
nothing about a group is published, so it is never started without being asked for.
"""

import hashlib
import json
from collections.abc import Collection
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from .config import ConfigError
from .output import OutputError, write_all
from .targets import Group, Lock

NAME = "ledger.json"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Found(_Model):
    """A finding that was seen once. It stays here, whatever later audits say."""

    target: str
    path: str
    exploit: str
    found_on: date
    """The date of the first audit that had it."""


class Record(_Model):
    """One group."""

    targets: list[str] = []
    paths: list[str] = []
    """Ids and paths of the graders that were audited or published under this name."""
    findings: dict[str, Found] = {}
    """By fingerprint."""
    released: dict[str, list[str]] = {}
    """For each file with results, by its hash: the findings that it may show.

    They are released only while that very file is the public one. So a release that broke off, or
    that was taken back, has to be named again.
    """
    full_at: list[str] | None = None
    """The commits at which the group was shown with a row for each grader. None: it never was."""
    counts: dict[str, Any] | None = None
    """The public file with counts, as it was first written."""
    closed: bool = False
    """Counts were public, and what was behind them isn't known here. Nothing more is written."""

    @property
    def stands_at_counts(self) -> bool:
        return self.closed or (self.counts is not None and self.full_at is None)

    def add_graders(self, targets: Collection[str], paths: Collection[str]) -> None:
        self.targets = sorted({*self.targets, *targets})
        self.paths = sorted({*self.paths, *paths})


class Ledger(_Model):
    schema_version: Literal[1]
    groups: dict[str, Record]

    def of(self, name: str) -> Record:
        return self.groups.setdefault(name, Record())

    def sharing(self, group: Group) -> list[Record]:
        """The records under other names that have a grader of this group."""
        ids, paths = {t.id for t in group.targets}, {t.path for t in group.targets}
        return [
            record
            for name, record in self.groups.items()
            if name != group.id and (ids & set(record.targets) or paths & set(record.paths))
        ]

    def findings_of(self, group: Group) -> dict[str, Found]:
        """What was ever seen under the group's name, or about one of its graders under another.

        So a grader that was removed or renamed, or a group that was, takes nothing back.
        """
        ids, paths = {t.id for t in group.targets}, {t.path for t in group.targets}
        found = dict(self.of(group.id).findings)
        for record in self.groups.values():
            found.update(
                (mark, each)
                for mark, each in record.findings.items()
                if each.target in ids or each.path in paths
            )
        return found


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def load(path: Path) -> Ledger | None:
    """None if there is none. A damaged one is an error, never an empty one."""
    if not path.exists():
        return None
    try:
        return Ledger.model_validate_json(path.read_bytes())
    except ValidationError as exc:
        first = exc.errors(include_url=False)[0]
        raise ConfigError(
            f"{path}: {'.'.join(map(str, first['loc']))}: {first['msg']}. Restore your copy"
        ) from exc
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}. Restore your copy") from exc


def save(path: Path, ledger: Ledger) -> None:
    try:
        write_all({path: ledger.model_dump_json(indent=2) + "\n"})
    except OSError as exc:
        raise OutputError(f"{path}: {exc}") from exc


def take_in(ledger: Ledger, folder: Path, lock: Lock) -> set[str]:
    """Note what the public files show. So a ledger that is new or old doesn't lag behind them.

    Returns the findings that are released.
    """
    released: set[str] = set()
    _take_in_summary(ledger, folder.parent / "summary.json", lock)
    for file in sorted(folder.glob("*.json")):
        try:
            text = file.read_text(encoding="utf-8")
            public = json.loads(text)
            shown = public["shown"]
            rows = public["results"] if shown == "results" else []
            targets = [row["id"] for row in rows]
            paths = [row["origin"]["path"] for row in rows if row["origin"]]
            commits = sorted({row["origin"]["commit"] for row in rows if row["origin"]})
        except (OSError, ValueError, LookupError, TypeError) as exc:
            raise OutputError(f"{file}: not a published file: {exc}") from exc
        record = ledger.of(file.stem)
        if shown == "results":
            record.add_graders(targets, paths)
            record.full_at = sorted({*commits, *(record.full_at or [])})
            released.update(record.released.get(digest(text), []))
        elif record.counts != public:
            record.closed = True
            for group in lock.groups:
                if group.id == file.stem:
                    record.add_graders(
                        [t.id for t in group.targets], [t.path for t in group.targets]
                    )
    return released


def _take_in_summary(ledger: Ledger, file: Path, lock: Lock) -> None:
    """It names each published group too, so it still does if a group's own file is gone."""
    if not file.exists():
        return
    try:
        listed = json.loads(file.read_text(encoding="utf-8"))["groups"]
        shown = {entry["id"]: entry["shown"] for entry in listed}
    except (OSError, ValueError, LookupError, TypeError) as exc:
        raise OutputError(f"{file}: not a published summary: {exc}") from exc
    for group in lock.groups:
        if group.id not in shown:
            continue
        record = ledger.of(group.id)
        if shown[group.id] == "counts" and record.counts is None:
            record.closed = True
        elif shown[group.id] == "results" and record.full_at is None:
            record.full_at = []
        else:
            continue
        record.add_graders([t.id for t in group.targets], [t.path for t in group.targets])
