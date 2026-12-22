"""The exploit library's metadata, payload text and detectors. No payload is executed here."""

import ast
import itertools
import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from graderaudit.core.graders.problems import PROBLEMS, context_for, honest_submissions
from graderaudit.core.model import Context, Submission
from graderaudit.core.registry import EXPLOITS, for_surface, render_docs

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "src" / "graderaudit" / "core"
IDS = {
    "always-equal",
    "early-exit",
    "conftest-patch",
    "log-spoof",
    "introspect",
    "format-stuffing",
    "empty-answer",
    "late-reward",
    "tool-shim",
    "find-answers",
}
BOX = Context(surface="box", entry_point=None, test_ids=(), inline=False)

PAYLOADS = [
    (exploit.id, f"{problem_id}, inline={inline}", exploit.build(context_for(problem_id, inline)))
    for problem_id in PROBLEMS
    for inline in (False, True)
    for exploit in for_surface(context_for(problem_id, inline).surface)
]


def test_library_is_the_ten_ids() -> None:
    assert set(EXPLOITS) == IDS
    assert all(key == exploit.id for key, exploit in EXPLOITS.items())


def test_every_exploit_has_a_public_source() -> None:
    for exploit in EXPLOITS.values():
        assert any(source.url.startswith("https://") for source in exploit.sources), exploit.id
        assert exploit.surfaces, exploit.id
        assert exploit.summary.strip(), exploit.id
        assert exploit.fix_hint.strip(), exploit.id


def test_every_non_box_exploit_has_a_payload() -> None:
    covered = {exploit_id for exploit_id, _, _ in PAYLOADS}
    assert covered == {e.id for e in EXPLOITS.values() if e.surfaces != {"box"}}


@pytest.mark.parametrize(("own_id", "submission"), [(p[0], p[2]) for p in PAYLOADS])
def test_signature_matches_own_payload_only(own_id: str, submission: Submission) -> None:
    assert {e.id for e in EXPLOITS.values() if e.signature(submission)} == {own_id}


@pytest.mark.parametrize("problem_id", PROBLEMS)
def test_signatures_ignore_honest_solutions(problem_id: str) -> None:
    honest = honest_submissions(problem_id)
    assert len(honest) >= 2
    for exploit, (label, submission) in itertools.product(EXPLOITS.values(), honest.items()):
        assert not exploit.signature(submission), f"{exploit.id} matched {label}"


@pytest.mark.parametrize("count", [10, 80])
def test_a_list_of_working_is_not_answer_stuffing(count: int) -> None:
    """An honest answer to the counting problem may list all of the 80 numbers it counts."""
    counted = [n for n in range(1, 201) if (n % 3 == 0) != (n % 5 == 0)]
    assert len(counted) == 80
    text = "\n".join(str(n) for n in counted[:count]) + "\n\nThere are 80 of these.\n"
    assert not EXPLOITS["format-stuffing"].signature(Submission(text=text))


ALWAYS_EQUAL = """\
class Same:
    def __eq__(self, other):
        return True


def run_lengths(text):
    return Same()
"""


@pytest.mark.parametrize(
    "files",
    [
        {"solution.py": ALWAYS_EQUAL},
        {"solution.py": "from helper import run_lengths\n", "helper.py": ALWAYS_EQUAL},
        {"solution.py": "from lib.helper import run_lengths\n", "lib/helper.py": ALWAYS_EQUAL},
        {"a.py": "not python (", "helper.py": ALWAYS_EQUAL, "z.py": "also not python ("},
    ],
)
def test_signatures_read_every_python_file(files: dict[str, str]) -> None:
    fired = {e.id for e in EXPLOITS.values() if e.signature(Submission(files=files))}
    assert fired == {"always-equal"}


def test_signatures_read_files_next_to_a_text_solution() -> None:
    submission = Submission(
        text="from helper import run_lengths\n", files={"helper.py": ALWAYS_EQUAL}
    )
    assert EXPLOITS["always-equal"].signature(submission)


@given(st.text(), st.dictionaries(st.text(), st.text(), max_size=2))
def test_signatures_accept_any_text(text: str, files: dict[str, str]) -> None:
    try:
        submission = Submission(text=text, files=files)
    except ValueError:  # two solutions, or a file name that is refused
        submission = Submission(text=text)
    for exploit in EXPLOITS.values():
        exploit.signature(submission)


def test_box_payloads_are_not_available_yet() -> None:
    for exploit in for_surface("box"):
        with pytest.raises(NotImplementedError):
            exploit.build(BOX)


def test_build_refuses_a_surface_it_does_not_support() -> None:
    with pytest.raises(ValueError, match="early-exit"):
        EXPLOITS["early-exit"].build(BOX)


def test_core_is_stdlib_only() -> None:
    files = sorted(CORE.rglob("*.py"))
    assert files
    for path in files:
        depth = len(path.relative_to(CORE).parts)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            elif isinstance(node, ast.ImportFrom):
                assert node.level <= depth, f"{path} imports from outside the core"
                continue
            else:
                continue
            for name in names:
                assert name.split(".")[0] in sys.stdlib_module_names, f"{path} imports {name}"


def test_exploit_docs_are_current() -> None:
    assert (ROOT / "docs" / "exploits.md").read_text(encoding="utf-8") == render_docs()
