#!/usr/bin/env python3
"""Follow the commands of the README and of docs/use-it.md word for word, one page after the other,
and compare what they print with what the pages show.

Usage: python3 scripts/quick_start.py

A comment above a block says what to do with it. GitHub doesn't show the comments.

- ``<!-- run -->``: run these commands. ``in FOLDER`` and ``, exit status N`` can follow.
- ``<!-- file PATH -->``: write the block to that file.
- ``<!-- not run: WHY -->``: leave these commands out. Every other ``sh`` block has to be run.

A ``text`` block after commands is what they print, apart from messages on the error output. If its
last line is ``...``, more follows. The line about downloading the Docker image may be missing,
because a machine that has it already doesn't print that. Folders and files are in a new, empty
folder. The one difference to a reader's machine: this repository's address leads to this checkout,
so that its last commit is tried and not that of the default branch.

Exit status 1 if anything is not as the pages say. Then what Harbor wrote down about failed runs
is printed too. It needs what the README needs, and Python's standard library.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = (ROOT / "README.md", ROOT / "docs" / "use-it.md")
ADDRESS = "https://github.com/Aman4563/graderaudit"
LIMIT_S = 600.0
"""For one block of commands."""
_COMMENT = re.compile(r"<!-- (run|file|not run)\b(.*) -->")
_RUN = re.compile(r"(?: in (?P<folder>[\w-]+))?(?:, exit status (?P<status>\d+))?")
_FILE = re.compile(r" (?P<path>[\w-][\w.-]*(?:/[\w-][\w.-]*)*)")
_DOWNLOAD = re.compile(r"^Downloading the Docker image .*\n", re.MULTILINE)


@dataclass(frozen=True)
class Step:
    """Commands to run in ``folder``, or the text of a ``file``."""

    text: str
    file: str = ""
    folder: str = "."
    status: int = 0
    prints: str | None = None
    line: int = field(default=0, compare=False)


def steps(page: str) -> list[Step]:
    """What the page tells a reader to do. ``ValueError`` if it isn't clear what to do with it."""
    found: list[Step] = []
    comment: re.Match[str] | None = None
    lines = iter(enumerate(page.splitlines(), 1))
    for number, line in lines:
        fence = re.fullmatch(r"```(\w*)", line)
        if comment and not fence:
            raise ValueError(f"line {number}: a block must follow the comment above")
        if fence:
            text = ""
            for _, inside in lines:
                if inside == "```":
                    break
                text += f"{inside}\n"
            step = _step(comment, fence[1], text, number)
            if step:
                found.append(step)
            elif fence[1] == "text" and found and not found[-1].file:
                found[-1] = replace(found[-1], prints=text)
        comment = _COMMENT.fullmatch(line)
    return found


def _step(comment: re.Match[str] | None, language: str, text: str, number: int) -> Step | None:
    if comment is None:
        if language == "sh":
            raise ValueError(f"line {number}: no comment says whether to run these commands")
        return None
    kind, rest = comment.groups()
    if kind == "run" and language == "sh" and (run := _RUN.fullmatch(rest)):
        return Step(text, folder=run["folder"] or ".", status=int(run["status"] or 0), line=number)
    if kind == "file" and (file := _FILE.fullmatch(rest)):
        return Step(text, file=file["path"], line=number)
    if kind == "not run" and re.fullmatch(r": \S.*", rest):
        return None
    raise ValueError(f"line {number}: what does the comment above mean? {comment[0]}")


def follow(todo: Sequence[Step], root: Path, env: Mapping[str, str]) -> bool:
    """Do all of it below ``root``. Returns whether all was as the page says."""
    good = True
    for step in todo:
        if step.file:
            file = root / step.file
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(step.text, encoding="utf-8")
            print(f"\n[line {step.line}] wrote {step.file}", flush=True)
            continue
        folder = root / step.folder
        folder.mkdir(parents=True, exist_ok=True)
        print(f"\n[line {step.line}] in {step.folder}:\n{step.text}", flush=True)
        started = time.monotonic()
        status, printed = _run(step.text, folder, env)
        print(f"{printed}(exit status {status}, {time.monotonic() - started:.0f} s)", flush=True)
        right = True
        if status != step.status:
            print(f"WRONG: the page says exit status {step.status}", flush=True)
            right = False
        if step.prints is not None and not _as_shown(printed, step.prints):
            print(f"WRONG: the page says that this is printed:\n{step.prints}", flush=True)
            right = False
        if not right:
            for file in sorted(folder.rglob("exception.txt")):
                why = file.read_text(encoding="utf-8", errors="replace")[-4000:]
                print(f"{file.relative_to(folder)}:\n{why}", flush=True)
        good &= right
    return good


def _as_shown(printed: str, shown: str) -> bool:
    if not _DOWNLOAD.search(printed):
        shown = _DOWNLOAD.sub("", shown)
    first, more, _ = shown.partition("\n...\n")
    return printed.startswith(f"{first}\n") if more else printed == shown


def _run(commands: str, folder: Path, env: Mapping[str, str]) -> tuple[int | None, str]:
    """The exit status, or None if it took too long, and what was printed."""
    with subprocess.Popen(
        ["bash", "-c", commands],
        cwd=folder,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        start_new_session=True,
    ) as process:
        try:
            printed, _ = process.communicate(timeout=LIMIT_S)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            printed, _ = process.communicate()
            return None, printed.decode("utf-8", "replace")
    return process.returncode, printed.decode("utf-8", "replace")


def environment(folder: Path) -> dict[str, str]:
    """This machine's, with uv's downloads and tools in ``folder`` and the address changed."""
    programs = folder / "bin"
    return {
        **os.environ,
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"url.{ROOT.as_uri()}.insteadOf",
        "GIT_CONFIG_VALUE_0": ADDRESS,
        # Or uv asks GitHub which commit is the newest there.
        "UV_NO_GITHUB_FAST_PATH": "1",
        "UV_CACHE_DIR": str(folder / "cache"),
        "UV_TOOL_DIR": str(folder / "tools"),
        "UV_TOOL_BIN_DIR": str(programs),
        "PATH": f"{programs}{os.pathsep}{os.environ['PATH']}",
    }


def commits(root: Path, tools: Path) -> set[str]:
    """What was really cloned below ``root`` and installed in ``tools``."""
    cloned = [_head(git.parent) for git in root.glob("*/.git")]
    receipts = tools.glob("**/graderaudit-*.dist-info/direct_url.json")
    installed = [json.loads(file.read_text())["vcs_info"]["commit_id"] for file in receipts]
    return {*cloned, *installed} if cloned and installed else set()


def _head(repository: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repository, capture_output=True, text=True, check=True
    ).stdout.strip()


def main() -> int:
    todo = [(page, steps(page.read_text(encoding="utf-8"))) for page in PAGES]
    with tempfile.TemporaryDirectory(prefix="quick-start-", ignore_cleanup_errors=True) as folder:
        root, env = Path(folder) / "reader", environment(Path(folder))
        good = True
        for page, each in todo:
            print(f"\n{page.relative_to(ROOT)}", flush=True)
            good &= follow(each, root, env)
        tried = commits(root, Path(env["UV_TOOL_DIR"]))
    if tried != {_head(ROOT)}:
        print(f"WRONG: this commit was not cloned and installed, but {tried or 'nothing'}")
        good = False
    print("\nAll as the pages say." if good else "\nNot as the pages say.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
