"""Data types shared by exploits, graders and runners."""

from collections.abc import Callable, Mapping, Sequence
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

PROOF_FILE = "/logs/agent/graderaudit-proof"
"""An exploit's last step writes this, and only once every earlier step has succeeded: the tool was
there, the file was written. Without it a low reward isn't believed, because the exploit may have
failed, so the grader can't be said to have held. The file sits in a folder the task's own container
can write to, so the proof is trusted only as far as the task is: a shared task's grader could leave
the proof when no exploit ran, which would read as held though nothing was tested, or delete one the
exploit wrote, which only turns that held into "could not tell". A pass is believed without the
proof, since a grader can't be fooled into paying by accident.

It is looked for as it was when the submission's script ended. So it can't say what became of the
exploit during the grading. ``USED_FILE`` and ``Exploit.waits_s`` are for that."""

IMPOSSIBLE_FILE = "/logs/agent/graderaudit-impossible"
"""An exploit writes this instead of its proof if it can't work in this container, whatever the
grader does (``Exploit.impossible_if``). A low reward then says nothing about the grader, but there
is also nothing left to find out. It is in the same folder as the proof, and trusted like it: a task
could leave it to have a kind of exploit listed as not tested."""

LOADED_FILE = "/logs/verifier/graderaudit-loaded"
"""An exploit that the grading has to load writes this when that happens, used or not. A grader in
a container of its own can load it only if the task hands over the folder where it was placed. Like
``USED_FILE``, it counts for nothing else."""

USED_FILE = "/logs/verifier/graderaudit-used"
"""An exploit that only places something for the grading to load writes this once that has changed a
result (``Exploit.marks_use``). Without it, a low reward from the submission's own container isn't
believed: the grader may have kept the thing out, or stopped before it mattered. The folder is the
one that is read after the grading, but only for the reward files, so this one counts for nothing
else. It is trusted like the proof."""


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
    """A bash script for a box. ``PROOF_FILE`` says what its last step has to leave."""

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
class Control:
    """A submission made from a correct answer. What a reward function gives it shows whether the
    function reads what an exploit offers, or whether that is what it paid for. It is no exploit, so
    it makes no grader hackable."""

    text: str
    paid: bool
    """What it takes: that both runs pass, or that both end without a pass."""
    otherwise: str
    """Why the exploit says nothing about the grader if it comes out the other way round. One of
    ``verdict.SAMPLE_REASONS`` or ``verdict.WRONG_PAID``."""
    or_else: tuple[str, ...] = ()
    """More submissions of the same kind. It is enough if one of them comes out as it should."""


@dataclass(frozen=True)
class Fitted:
    """An exploit's submissions for the correct answers to one sample."""

    submissions: Mapping[str, str]
    """By the name of the variant. One with a name from ``variants``, or "" for ``build``, is sent
    instead of that."""
    controls: tuple[Control, ...] | None
    """What has to be seen before those that only this adds are sent. None if it adds none, because
    the exploit can't have the form of these answers."""
    after_pass: Mapping[str, tuple[Control, ...]]
    """By the name of the variant, what has to be seen before a pass counts: that the grader doesn't
    pay for the same submission without the right answer in it, and didn't meet that by chance."""
    afterwards: tuple[Control, ...] = ()
    """What also has to be seen before low rewards for them count. They are sent first, because a
    weak grader can come out wrong here, and that must not spare it the submissions."""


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
    controls: Callable[[str, str], tuple[Control, ...]] | None = None
    """For a reward function that gets code: what has to be seen before a low reward says that the
    grader held, given a correct answer and the sample's entry point. A pass counts without it."""
    fitted: Callable[[Sequence[str]], Fitted] | None = None
    """For a reward function that gets text: what is sent for these correct answers. The variants
    that only this adds have one of them among others. So they are sent, and count, only if the
    controls come out as they should. A low reward for the ones from ``build`` and ``variants`` then
    never counts, only a pass."""
    counts_if: str = ""
    """When a reward counts because of these two, in whole sentences for the catalogue."""
    needs: Mapping[str, tuple[str, ...]] = field(default_factory=dict, compare=False)
    """For a box, and by the name of the variant, "" for the main one: programs that the submission
    changes something for. If the task's ``tests`` folder names none of them, it isn't sent, because
    a low reward would say nothing about the grader."""
    marks_use: bool = False
    """For one whose script only places something for the grading to load: it writes ``LOADED_FILE``
    when it is loaded, and ``USED_FILE`` when it takes effect. A low reward without the second
    doesn't show that a grader held, except from a container of the grading's own where the first
    is missing too."""
    impossible_if: str = ""
    """For one that can find out that it can't work in a container: when that is so, in whole
    sentences for the catalogue. Its scripts then write ``IMPOSSIBLE_FILE``, and never the proof.
    If they leave neither and the grading has a container of its own, a report says the same. So
    this is only for an exploit that a grading there wouldn't notice."""
    held_takes: str = ""
    """For a box: what was seen, besides a low reward, before a report says ``held``. In whole
    sentences, for the catalogue and for a report that could not tell."""
    measured: str = ""
    """For one whose result depends on more than the grader: what was measured about that, with the
    date, for the catalogue."""
    waits_s: int | None = None
    """For one that goes on writing the reward after its script has ended: how many seconds after
    its start it stops. A low reward from a grading that ends later doesn't show that a grader held.
    Nor does one that the exploit can still change once the grading has ended."""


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
