"""The folders that reports are written to, and the one that they must stay out of."""

import os
from collections.abc import Mapping
from pathlib import Path

MARKER = ".graderaudit-report"
_MARK = "This folder belongs to graderaudit. Each run replaces the report files in it.\n"
NAMES = {
    "json": "report.json",
    "md": "report.md",
    "junit": "junit.xml",
    "sarif": "report.sarif",
}
"""The file for each format. The names never depend on what was audited."""
_PARTIAL = ".partial"
RESULTS = "results"
"""In a project's own folder. It is committed, so only ``graderaudit publish`` writes there."""
PRIVATE = ".graderaudit"


class OutputError(ValueError):
    """The report can't be written there."""


def refuse_results(path: Path) -> None:
    """Raise if ``path`` is in the project's results folder, however it is written.

    A raw report names findings that may have to be withheld from the public for a while.
    """
    place = Path(os.path.realpath(path))
    for folder in (place, *place.parents):
        top = folder.parent
        if folder.name.casefold() == RESULTS and (
            top == Path.cwd().resolve() or (top / ".git").exists()
        ):
            raise OutputError(
                f"--out: {path} is in {RESULTS}/, which is meant to be public. Only graderaudit"
                f" publish writes there. Choose another folder, such as {PRIVATE}/my-report"
            )


def private_folder() -> Path:
    """In the current folder. Git ignores it, and other users of this machine can't read it."""
    folder = Path.cwd() / PRIVATE
    try:
        folder.mkdir(exist_ok=True)
        folder.chmod(0o700)
        (folder / ".gitignore").write_text("*\n", encoding="utf-8")
    except OSError as exc:
        raise OutputError(f"{folder}: {exc}") from exc
    return folder


def write_all(files: Mapping[Path, str]) -> None:
    """Write the files under other names, and rename them when all are complete."""
    parts = {final.with_name(f"{final.name}{_PARTIAL}"): final for final in files}
    try:
        for part, text in zip(parts, files.values(), strict=True):
            part.write_text(text, encoding="utf-8")
        for part, final in parts.items():
            part.replace(final)
    finally:
        for part in parts:
            part.unlink(missing_ok=True)


class ReportFolder:
    """A new or empty folder, or one that an earlier run wrote. Any other is refused at once."""

    def __init__(self, path: Path) -> None:
        refuse_results(path)
        self.path = path
        try:
            # Not exists(): a file or a broken link is also in the way.
            if path.is_dir() and any(path.iterdir()) and not self._is_ours():
                raise OutputError(
                    f"--out: {path} is not empty and isn't a report folder of graderaudit. "
                    "Nothing was changed. Choose a new or empty folder"
                )
        except OSError as exc:
            raise OutputError(f"--out: {exc}") from exc

    def _is_ours(self) -> bool:
        marker = self.path / MARKER
        if marker.is_symlink() or not marker.is_file():
            return False
        return marker.read_bytes() == _MARK.encode()

    def claim(self) -> None:
        """Create and mark the folder, and tell git to leave it alone.

        A report names findings about graders that may belong to other people, so ``git add -A``
        mustn't take it along.
        """
        try:
            self.path.mkdir(parents=True, exist_ok=True)
            (self.path / MARKER).write_text(_MARK, encoding="utf-8")
            # A link is replaced, not written through.
            (self.path / ".gitignore").unlink(missing_ok=True)
            (self.path / ".gitignore").write_text("*\n", encoding="utf-8")
        except OSError as exc:
            raise OutputError(f"--out: {exc}") from exc

    def clear(self) -> None:
        """Remove an earlier report, so that it can't pass for the new one."""
        try:
            if not self.path.is_dir():
                return
            for name in NAMES.values():
                (self.path / name).unlink(missing_ok=True)
                (self.path / f"{name}{_PARTIAL}").unlink(missing_ok=True)
        except OSError as exc:
            raise OutputError(f"--out: {exc}") from exc

    def write(self, files: Mapping[str, str]) -> None:
        """All of them or none."""
        try:
            write_all({self.path / name: text for name, text in files.items()})
        except OSError as exc:
            raise OutputError(f"--out: {exc}") from exc
