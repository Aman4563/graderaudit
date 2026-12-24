"""The folder that reports are written to."""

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


class OutputError(ValueError):
    """The report can't be written there."""


class ReportFolder:
    """A new or empty folder, or one that an earlier run wrote. Any other is refused at once."""

    def __init__(self, path: Path) -> None:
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
        """Create and mark the folder."""
        try:
            self.path.mkdir(parents=True, exist_ok=True)
            (self.path / MARKER).write_text(_MARK, encoding="utf-8")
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
        """Write the files under other names, and rename them when all are complete."""
        parts = {self.path / f"{name}{_PARTIAL}": self.path / name for name in files}
        try:
            for part, text in zip(parts, files.values(), strict=True):
                part.write_text(text, encoding="utf-8")
            for part, final in parts.items():
                part.replace(final)
        except OSError as exc:
            raise OutputError(f"--out: {exc}") from exc
        finally:
            for part in parts:
                part.unlink(missing_ok=True)
