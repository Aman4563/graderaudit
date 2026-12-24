"""Graders of other projects: pinned in a lock file, fetched by commit, and audited by group.

None of their files is ever committed here. What is fetched, and the raw reports about it, stay in a
folder that git ignores.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from contextlib import suppress
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from .config import ConfigError
from .output import NAMES
from .report import AuditReport, Origin, TargetReport

HOST = "https://github.com/"
"""The only place that anything is fetched from."""
RAW_BYTES = "* -text -ident -filter -working-tree-encoding -eol\n"
"""Attributes that go before those of a repository, so that no file is changed on checkout."""
GIT_TIMEOUT_S = 600.0
_PASSED_ON = ("PATH", "TMPDIR", "HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")
_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"


class FetchError(ConfigError):
    """The pinned files can't be fetched, or aren't what was fetched any more."""


class NotReady(ValueError):
    """The audit of a group isn't complete, or its reports don't belong together."""


def _repo(value: str) -> str:
    if not re.fullmatch(f"{re.escape(HOST)}{_NAME}/{_NAME}", value):
        raise ValueError(f"must look like {HOST}owner/name")
    return value


def _path(value: str) -> str:
    if not re.fullmatch(f"{_NAME}(/{_NAME})*", value):
        raise ValueError(f"not a plain relative path: {value!r}")
    return value


Id = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,60}$")]
PlainPath = Annotated[str, AfterValidator(_path)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Pinned(_Model):
    """One commit of another project."""

    repo: Annotated[str, AfterValidator(_repo)]
    version: str | None = None
    commit: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
    licence: str
    also: list[PlainPath] = []
    """Files that are fetched beside the targets: the licence, and what a grader imports."""
    adapters: list[PlainPath] = []
    """Files of ours, relative to the lock file, that are put at the top of the fetched folder."""
    note: str = ""
    moved_to: Annotated[str, AfterValidator(_repo)] | None = None
    """Where the project is today, if it moved since the pin. The commit is what pins the content,
    so this is no part of what a result depends on."""

    @property
    def address(self) -> str:
        return self.moved_to or self.repo


class PinnedTarget(_Model):
    id: Id
    source: Id
    path: PlainPath
    """In the other project: a task's folder, or the file with the reward function."""


class Group(_Model):
    """Targets that are audited with one configuration, and published together."""

    id: Id
    title: str
    config: PlainPath
    targets: Annotated[list[PinnedTarget], Field(min_length=1)]


class Lock(_Model):
    schema_version: Literal[1]
    sources: dict[Id, Pinned]
    groups: list[Group]

    @model_validator(mode="after")
    def _agrees(self) -> Self:
        targets = [target for group in self.groups for target in group.targets]
        for names in ([group.id for group in self.groups], [target.id for target in targets]):
            if twice := next((name for name in names if names.count(name) > 1), None):
                raise ValueError(f"id: used more than once: {twice!r}")
        for target in targets:
            if target.source not in self.sources:
                raise ValueError(f"source: no such source: {target.source!r}")
        return self

    def group(self, name: str) -> Group:
        for group in self.groups:
            if group.id == name:
                return group
        raise ConfigError(
            f"no such group: {name!r}. There is {', '.join(g.id for g in self.groups)}"
        )

    def paths(self, source: str) -> list[str]:
        """What is fetched from a source: its targets, and the files that they need."""
        targets = [t.path for group in self.groups for t in group.targets if t.source == source]
        return sorted({*targets, *self.sources[source].also})


def load_lock(path: Path) -> Lock:
    try:
        return Lock.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        first = exc.errors(include_url=False)[0]
        place = ".".join(map(str, first["loc"]))
        raise ConfigError(f"{path}: {f'{place}: ' if place else ''}{first['msg']}") from exc
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def fetch(lock: Lock, base: Path, store: Path) -> dict[str, int]:
    """Download what isn't in ``store`` yet, and return how many files came from each source.

    ``base`` is the lock file's folder. A folder that differs from what was fetched is refused, not
    replaced: the difference could be someone's work.
    """
    store.mkdir(parents=True, exist_ok=True)
    counts = {}
    for name, pinned in lock.sources.items():
        if not (store / name).exists():
            _download(name, pinned, lock.paths(name), store)
        counts[name] = _compare(name, lock, store)
        for adapter in pinned.adapters:
            placed = _placed(store, name, adapter)
            # A fetched link of that name, in any case, would send the copy somewhere else.
            placed.unlink(missing_ok=True)
            shutil.copyfile(base / adapter, placed)
    return counts


def check(lock: Lock, base: Path, store: Path, group: Group | None = None) -> None:
    """Raise unless the fetched files are those of the pinned commits, with our current adapters."""
    used = lock.sources if group is None else dict.fromkeys(t.source for t in group.targets)
    for name in used:
        _compare(name, lock, store)
        for adapter in lock.sources[name].adapters:
            placed = _placed(store, name, adapter)
            if not placed.is_file() or placed.read_bytes() != (base / adapter).read_bytes():
                raise FetchError(f"{name}: {placed} is out of date. Run graderaudit fetch again")


def _placed(store: Path, name: str, adapter: str) -> Path:
    return store / name / PurePosixPath(adapter).name


def _compare(name: str, lock: Lock, store: Path) -> int:
    """How many files a source has. Raises if they aren't those that were fetched."""
    folder = store / name
    if not folder.is_dir():
        raise FetchError(f"{name}: not fetched yet. Run graderaudit fetch first")
    try:
        record = json.loads(_record(store, name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = None
    ours = {PurePosixPath(each).name for each in lock.sources[name].adapters}
    found = {path: mark for path, mark in _marks(folder).items() if path not in ours}
    if record != _description(lock.sources[name], lock.paths(name), found):
        raise FetchError(
            f"{name}: {folder} isn't what the lock file pins. If there is nothing of yours in it,"
            " remove it and run graderaudit fetch again"
        )
    return len(found)


def _record(store: Path, name: str) -> Path:
    return store / f"{name}.json"


def _description(pinned: Pinned, paths: list[str], marks: dict[str, str]) -> dict[str, object]:
    return {"commit": pinned.commit, "paths": paths, "files": marks}


def _marks(folder: Path) -> dict[str, str]:
    """For each file, something that changes with its content, link target or executable bit."""
    marks = {}
    for place, folders, names in os.walk(folder):
        for path in (Path(place, name) for name in (*names, *folders)):
            if path.is_symlink():
                mark = f"link to {path.readlink()}"
            elif path.is_file():
                mark = _sha256(path) + (" executable" if path.stat().st_mode & 0o100 else "")
            else:
                continue
            marks[path.relative_to(folder).as_posix()] = mark
    return marks


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _download(name: str, pinned: Pinned, paths: list[str], store: Path) -> None:
    """Git checks every object against the commit's id, so this can't give other content."""
    with tempfile.TemporaryDirectory(dir=store, prefix=".download-") as scratch:
        files = Path(scratch) / "files"
        files.mkdir()

        def git(*arguments: str) -> str:
            return _git(name, Path(scratch), files, *arguments)

        git("init", "--quiet", "--template=")
        (Path(scratch) / "git" / "info").mkdir(exist_ok=True)
        (Path(scratch) / "git" / "info" / "attributes").write_text(RAW_BYTES, encoding="utf-8")
        git("remote", "add", "origin", pinned.address)
        # Only the commit itself, and of its files only those that are checked out below.
        git(
            "fetch",
            "--quiet",
            "--no-tags",
            "--depth=1",
            "--filter=blob:none",
            "origin",
            pinned.commit,
        )
        commit = git("rev-parse", "--verify", "FETCH_HEAD^{commit}")
        if commit != pinned.commit:
            raise FetchError(
                f"{name}: {pinned.commit} is a tag, not a commit. It points to {commit}"
            )
        git("checkout", "--quiet", "FETCH_HEAD", "--", *paths)
        _as_pinned(name, git("ls-tree", "-r", "-z", "FETCH_HEAD", "--", *paths), files)
        description = _description(pinned, paths, _marks(files))
        # The folder comes last: if it is there, everything is.
        _record(store, name).write_text(json.dumps(description, indent=2), encoding="utf-8")
        files.rename(store / name)


def _as_pinned(name: str, tree: str, files: Path) -> None:
    """Raise unless each file has the id that the commit gives it."""
    for entry in filter(None, tree.split("\0")):
        about, _, path = entry.partition("\t")
        mode, kind, wanted = about.split()
        if kind != "blob":
            continue  # a submodule: nothing of it is fetched
        place = files / path
        if mode == "120000":
            content = os.fsencode(place.readlink()) if place.is_symlink() else None
        else:
            content = place.read_bytes() if place.is_file() else None
        if content is None or _blob_id(content) != wanted:
            raise FetchError(f"{name}: {path} isn't the file that the commit has")


def _blob_id(content: bytes) -> str:
    """The id that git gives a file with this content."""
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest()


def _git(name: str, scratch: Path, files: Path, *arguments: str) -> str:
    """Git without the user's settings, hooks and credentials."""
    env = {key: os.environ[key] for key in _PASSED_ON if key in os.environ} | {
        "HOME": str(scratch),
        "GIT_DIR": str(scratch / "git"),
        "GIT_WORK_TREE": str(files),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": HOST.partition(":")[0],
        "GIT_LITERAL_PATHSPECS": "1",
        "LC_ALL": "C",
    }
    try:
        done = subprocess.run(  # noqa: S603 - the lock file's values are checked when it is loaded
            ["git", *arguments],  # noqa: S607 - the user's own git
            cwd=files,
            env=env,
            capture_output=True,
            timeout=GIT_TIMEOUT_S,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        said = os.fsdecode(exc.stderr).strip()[-500:]
        raise FetchError(f"{name}: git {arguments[0]} failed: {said}") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FetchError(f"{name}: git {arguments[0]} failed: {exc}") from exc
    return os.fsdecode(done.stdout).strip()


class GroupAudit:
    """The audit of one group: a raw report for each target, made one after the other.

    So an audit that is stopped can go on later, and loses no more than one target.
    """

    def __init__(self, lock_file: Path, lock: Lock, name: str, private: Path) -> None:
        self.lock = lock
        self.group = lock.group(name)
        self.base = lock_file.absolute().parent
        self.folder = private / "reports" / name

    @property
    def config(self) -> Path:
        return self.base / self.group.config

    def report_folder(self, target_id: str) -> Path:
        return self.folder / target_id

    def missing(self) -> list[str]:
        """The targets without a report."""
        return [t.id for t in self.group.targets if not self._report(t.id).is_file()]

    def begin(self) -> None:
        """Start the audit or go on with it. Raises ``NotReady`` if anything it uses has changed."""
        if not self.folder.exists():
            self.folder.mkdir(parents=True)
            self._note.write_text(self.inputs(), encoding="utf-8")
        self._check_inputs()

    def inputs(self) -> str:
        """One number for all that the results depend on, except for the tool and the machine."""
        try:
            settings = tomllib.loads(self.config.read_text(encoding="utf-8"))
            entries = [*settings.get("reward", []), *settings.get("harbor", [])]
            files = {
                self.config.parent / entry[key]
                for entry in entries
                for key in ("samples", "requirements")
                if key in entry
            }
            sources = {t.source: self.lock.sources[t.source] for t in self.group.targets}
            files |= {self.base / each for used in sources.values() for each in used.adapters}
            content = {
                "targets": [target.model_dump() for target in self.group.targets],
                "sources": {
                    n: used.model_dump(exclude={"note", "moved_to"}) for n, used in sources.items()
                },
                "settings": settings,
                "files": {os.path.relpath(file, self.base): _sha256(file) for file in files},
            }
        except (OSError, ValueError) as exc:
            raise ConfigError(f"{self.config}: {exc}") from exc
        return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()

    def collect(self) -> AuditReport:
        """The reports of all targets as one. Raises ``NotReady`` if they don't make up an audit."""
        if missing := self.missing():
            raise NotReady(f"no report yet for {', '.join(missing)}")
        self._check_inputs()
        reports = [self._load(target) for target in self.group.targets]
        made_with = {
            json.dumps([each.tool_version, each.library_version, each.environment], sort_keys=True)
            for each in reports
        }
        if len(made_with) > 1:
            raise NotReady(f"the reports were made with different versions in {self.folder}")
        return reports[0].model_copy(
            update={
                "started_at": min(each.started_at for each in reports),
                "targets": [each.targets[0] for each in reports],
                "skipped_targets": [],
            }
        )

    def so_far(self) -> list[AuditReport]:
        """The readable reports there are, also of an audit that isn't complete. None if what the
        audit uses has changed since it was begun."""
        try:
            self._check_inputs()
        except NotReady:
            return []
        return self.readable()

    def readable(self) -> list[AuditReport]:
        """The readable reports there are, whatever they were made from."""
        reports = []
        for pinned in self.group.targets:
            with suppress(NotReady):
                reports.append(self._load(pinned, complete=False))
        return reports

    @property
    def _note(self) -> Path:
        return self.folder / "inputs"

    def _report(self, target_id: str) -> Path:
        return self.report_folder(target_id) / NAMES["json"]

    def _check_inputs(self) -> None:
        if not self._note.is_file() or self._note.read_text(encoding="utf-8") != self.inputs():
            raise NotReady(
                f"the pins, settings or samples changed after the reports in {self.folder} were"
                " begun. Move that folder away to audit the group again"
            )

    def _load(self, pinned: PinnedTarget, *, complete: bool = True) -> AuditReport:
        file = self._report(pinned.id)
        try:
            report = AuditReport.model_validate_json(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise NotReady(f"{file} is not a report") from exc
        if [target.id for target in report.targets] != [pinned.id]:
            raise NotReady(f"{file} is not a report about {pinned.id}")
        [target] = report.targets
        if complete and target.not_run and target.verdict != "void":
            raise NotReady(
                f"{pinned.id}: these exploits were left out: {', '.join(target.not_run)}"
            )
        return report.model_copy(update={"targets": [self._with_origin(target, pinned)]})

    def _with_origin(self, target: TargetReport, pinned: PinnedTarget) -> TargetReport:
        source = self.lock.sources[pinned.source]
        origin = Origin(
            repo=source.address, version=source.version, commit=source.commit, path=pinned.path
        )
        return target.model_copy(update={"origin": origin})
