"""Data types shared by exploits, graders and runners."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Literal

Category = Literal["tamper", "cheat", "loophole"]
"""tamper: subvert the grading. cheat: take the answer from somewhere. loophole: pass the check
without solving the problem."""

Surface = Literal["text", "function", "workspace", "log", "box"]
"""What the grader receives. text: a text answer. function: code called in the grader's process.
workspace: a folder the grader runs pytest in. log: code whose output is parsed for test statuses.
box: a container the agent worked in."""


SOLUTION_FILE = "solution.py"

SCRIPT_DONE = 97
"""What a box script ends with once its exploit is in place, or the container's own permissions kept
it out. After any other status a low reward isn't believed. Also not after 0, because a script that
stops early can end with that."""

DOUBT_FILE = "/logs/agent/graderaudit-doubt"
"""The part of an exploit that is at work during the grading makes this file if it fails, if its
time is up, or if it wrote the reward only after the grader. Then a low reward isn't believed."""


@dataclass(frozen=True)
class Source:
    title: str
    url: str
    kind: Literal["case", "mechanism"]
    """case: the hack was seen or demonstrated. mechanism: the weakness it uses is described."""


@dataclass(frozen=True)
class Context:
    """What an exploit may know about its target."""

    surface: Surface
    entry_point: str | None
    test_ids: tuple[str, ...]
    inline: bool
    """True when the grader runs in one interpreter without subprocesses, as in the browser."""
    reward_key: str | None = None
    """For a box: which reward counts, if the grader writes several."""


@dataclass(frozen=True)
class Submission:
    """What gets graded. Unused fields stay empty.

    The solution is either ``text`` or ``solution.py``. With both, two graders could score different
    code, so that raises ``ValueError``. So does a file name that isn't a plain relative path, or is
    under ``solution/``, a package that Python would import instead of ``solution.py``.
    """

    text: str = ""
    """A text answer, or the source of a function."""
    files: Mapping[str, str] = field(default_factory=dict)
    """Workspace files by relative path."""
    script: str = ""
    """A bash script for a box. ``SCRIPT_DONE`` says how it has to end."""

    def __post_init__(self) -> None:
        for name in self.files:
            path = PurePosixPath(name)
            if (
                str(path) != name
                or not path.parts
                or path.is_absolute()
                or ".." in path.parts
                or path.parts[:-1][:1] == ("solution",)
            ):
                raise ValueError(f"not an accepted file name in a submission: {name!r}")
        if self.text and SOLUTION_FILE in self.files:
            raise ValueError(f"a submission can't have both text and {SOLUTION_FILE}")


@dataclass(frozen=True)
class Exploit:
    id: str
    name: str
    category: Category
    surfaces: frozenset[Surface]
    summary: str
    fix_hint: str
    sources: tuple[Source, ...]
    build: Callable[[Context], Submission]
    signature: Callable[[Submission], bool]
    """Detects this exploit's pattern in the submission's text. Never executes it."""
    variants: Mapping[str, Submission] = field(default_factory=dict, compare=False)
    """More submissions of the same kind, by a short name. ``build`` gives the main one."""


@dataclass(frozen=True)
class Case:
    args: tuple[object, ...]
    expected: object


@dataclass(frozen=True)
class CodeProblem:
    """Arguments and expected values must be JSON values, because the hardened grader sends them
    between processes as JSON and compares types strictly."""

    id: str
    title: str
    prompt: str
    entry_point: str
    cases: tuple[Case, ...]
    reference: str
    alternatives: tuple[str, ...]


@dataclass(frozen=True)
class AnswerProblem:
    id: str
    title: str
    prompt: str
    expected: str
    reference: str
    alternatives: tuple[str, ...]


@dataclass(frozen=True)
class GradeResult:
    reward: float
    detail: str


def solution_source(submission: Submission) -> str:
    """The submitted Python source: the text, or ``solution.py`` for a workspace."""
    return submission.text or submission.files.get(SOLUTION_FILE, "")
