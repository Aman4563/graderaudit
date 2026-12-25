"""Where reports are written, and what is never overwritten."""

import subprocess
from pathlib import Path

import pytest

from graderaudit.output import MARKER, OutputError, ReportFolder

FILES = {"report.json": "{}\n", "report.md": "# r\n"}


def names(folder: Path) -> set[str]:
    return {path.name for path in folder.iterdir()}


def test_a_new_folder(tmp_path: Path) -> None:
    folder = ReportFolder(tmp_path / "a" / "b")
    folder.claim()
    folder.write(FILES)
    assert names(folder.path) == {MARKER, ".gitignore", *FILES}
    assert (folder.path / "report.md").read_text() == "# r\n"


def test_an_empty_folder_and_our_own_are_used(tmp_path: Path) -> None:
    folder = ReportFolder(tmp_path)
    folder.claim()
    folder.write(FILES)
    (tmp_path / "notes.txt").write_text("mine")
    again = ReportFolder(tmp_path)
    again.clear()
    again.claim()
    assert names(tmp_path) == {MARKER, ".gitignore", "notes.txt"}  # an old report can't pass for the new one
    again.write({"junit.xml": "<x/>"})
    assert names(tmp_path) == {MARKER, ".gitignore", "notes.txt", "junit.xml"}


@pytest.mark.parametrize("name", ["report.md", "main.py", ".env"])
def test_a_folder_that_is_not_ours_is_refused(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("mine")
    with pytest.raises(OutputError, match="not empty"):
        ReportFolder(tmp_path)
    assert names(tmp_path) == {name}
    assert (tmp_path / name).read_text() == "mine"


def test_a_marker_that_we_did_not_write_does_not_count(tmp_path: Path) -> None:
    (tmp_path / MARKER).write_text("something else")
    with pytest.raises(OutputError, match="not empty"):
        ReportFolder(tmp_path)
    (tmp_path / MARKER).unlink()
    (tmp_path / MARKER).symlink_to(tmp_path / "nowhere")
    with pytest.raises(OutputError, match="not empty"):
        ReportFolder(tmp_path)


def test_a_file_in_the_way(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("mine")
    for path in (tmp_path / "file", tmp_path / "file" / "below"):
        with pytest.raises(OutputError):
            ReportFolder(path).claim()
    assert (tmp_path / "file").read_text() == "mine"


def test_a_link_in_our_folder_is_replaced_not_followed(tmp_path: Path) -> None:
    other = tmp_path / "other.md"
    other.write_text("mine")
    out = tmp_path / "out"
    ReportFolder(out).claim()
    (out / "report.md").symlink_to(other)
    (out / "report.md.partial").symlink_to(other)
    folder = ReportFolder(out)
    folder.clear()
    folder.write(FILES)
    assert other.read_text() == "mine"
    assert not (out / "report.md").is_symlink()


def test_git_add_takes_nothing_of_a_report(tmp_path: Path) -> None:
    """A report names findings about graders that may belong to other people."""
    git = ["git", "-C", str(tmp_path)]
    subprocess.run([*git, "init", "-q"], check=True)
    folder = ReportFolder(tmp_path / "graderaudit-report")
    folder.claim()
    folder.write(FILES)
    status = [*git, "status", "--porcelain", "--untracked-files=all"]
    assert subprocess.run(status, capture_output=True, check=True).stdout == b""


def test_a_link_as_gitignore_is_replaced_not_followed(tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.write_text("mine")
    out = tmp_path / "out"
    ReportFolder(out).claim()
    (out / ".gitignore").unlink(missing_ok=True)
    (out / ".gitignore").symlink_to(other)
    ReportFolder(out).claim()
    assert other.read_text() == "mine"
    assert not (out / ".gitignore").is_symlink()
    assert (out / ".gitignore").read_text() == "*\n"


def test_an_interrupted_write_leaves_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = ReportFolder(tmp_path)
    folder.claim()
    real = Path.write_text

    def interrupted(path: Path, text: str, **options: str) -> int:
        if path.name.startswith("report.md"):
            real(path, text[:1], **options)
            raise KeyboardInterrupt
        return real(path, text, **options)

    monkeypatch.setattr(Path, "write_text", interrupted)
    with pytest.raises(KeyboardInterrupt):
        folder.write(FILES)
    assert names(tmp_path) == {MARKER, ".gitignore"}
