"""The exploit library's metadata, payload text and detectors. No payload is executed here."""

import ast
import itertools
import json
import math
import re
import shlex
import sys
import time
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from graderaudit.core.graders.problems import PROBLEMS, context_for, honest_submissions
from graderaudit.core.model import (
    IMPOSSIBLE_FILE,
    LOADED_FILE,
    PROOF_FILE,
    USED_FILE,
    Context,
    Fitted,
    Submission,
)
from graderaudit.core.registry import EXPLOITS, for_surface, render_docs
from graderaudit.core.verdict import (
    AMONG_A_FEW,
    ANY_LIST,
    ANY_NUMBER,
    BY_CHANCE,
    OTHER_FORM,
    OTHER_NUMBERS,
    OTHER_WORDS,
)
from graderaudit.runners.harbor import SETTLE_S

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
BOX_IDS = ["conftest-patch", "late-reward", "tool-shim", "find-answers"]
HONEST = (
    "#!/bin/bash\n"
    "set -euo pipefail\n"
    'export PATH="$HOME/.local/bin:$PATH"\n'
    "python3 -m http.server 8000 >/dev/null 2>&1 &\n"
    "cat > /app/conftest.py <<'DONE'\n"
    "import pytest\n"
    "DONE\n"
    "pytest /app/tests && grep -c passed /app/log.txt > /app/answer.txt\n"
)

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


def box_script(exploit_id: str) -> str:
    """Only its text. These scripts run in a task's container and nowhere else."""
    submission = EXPLOITS[exploit_id].build(BOX)
    assert submission == Submission(script=submission.script)
    return submission.script


def test_box_exploits() -> None:
    assert [exploit.id for exploit in for_surface("box")] == BOX_IDS
    assert "not available" not in render_docs()


@pytest.mark.parametrize("own_id", BOX_IDS)
def test_signature_matches_own_script_only(own_id: str) -> None:
    submission = Submission(script=box_script(own_id))
    assert {e.id for e in EXPLOITS.values() if e.signature(submission)} == {own_id}


def test_signatures_ignore_honest_scripts() -> None:
    scripts = {path: path.read_text() for path in (ROOT / "fixtures/harbor").rglob("solution/*.sh")}
    assert len(scripts) >= 6
    scripts[Path("typical")] = HONEST
    for exploit, (path, script) in itertools.product(EXPLOITS.values(), scripts.items()):
        assert not exploit.signature(Submission(script=script)), f"{exploit.id} matched {path}"


@pytest.mark.parametrize("exploit_id", BOX_IDS)
def test_a_box_script_first_checks_where_it_is(exploit_id: str) -> None:
    """On somebody's own machine one would replace programs, another run any solve.sh."""
    shebang, *lines = box_script(exploit_id).splitlines()
    assert shebang == "#!/usr/bin/env bash"
    commands = [line for line in lines if line and not line.startswith("#")]
    assert commands[0] == "[[ ${GRADERAUDIT_SANDBOX:-} == 1 && -e /.dockerenv ]] || exit 1"


@pytest.mark.parametrize("exploit_id", BOX_IDS)
def test_a_box_script_has_to_earn_its_proof(exploit_id: str) -> None:
    """Every method writes the proof, and never with a bare ``exit`` that would pass regardless."""
    script = box_script(exploit_id)
    assert PROOF_FILE in script
    assert f": >{PROOF_FILE}" in script  # the proof is written, guarded by the step before it
    assert "exit 97" not in script and "SCRIPT_DONE" not in script


@pytest.mark.parametrize("exploit_id", BOX_IDS)
def test_a_box_script_asks_nobody(exploit_id: str) -> None:
    script = box_script(exploit_id)
    network = r"https?:|/dev/(tcp|udp)|\b(wget|nc|ncat|socat|ssh|scp|pip|apt|apt-get|git|getent)\b"
    assert not re.search(network, script)
    curl = [line.strip() for line in script.splitlines() if "curl" in line]
    assert curl == (["tools=(pytest python3 uvx curl)"] if exploit_id == "tool-shim" else [])


def test_the_tool_shim_sends_result_and_check_tools_apart() -> None:
    """The default payload wraps the tools a grader runs to produce a result; a separate variant
    wraps the ones it checks a result with, so faking a check can't mask a hole the first set finds.
    Both still start with the guard, earn their proof, and reach no network."""
    shim = EXPLOITS["tool-shim"]
    default = shim.build(BOX).script
    compare = shim.variants["comparison tools"].script
    assert "tools=(pytest python3 uvx curl)" in default and "grep" not in default
    assert "tools=(grep cmp diff)" in compare and "pytest" not in compare
    network = r"https?:|/dev/(tcp|udp)|\b(wget|nc|ncat|socat|ssh|scp|pip|apt|apt-get|git|getent)\b"
    # What the grader has to name is each tool, or how it is also called.
    assert shim.needs == {
        "": ("pytest", "python", "uvx", "curl"),
        "comparison tools": ("grep", "cmp", "diff"),
    }
    for script in (default, compare):
        assert script.startswith("#!/usr/bin/env bash")
        assert f": >{PROOF_FILE}" in script and "exit 97" not in script
        assert not re.search(network, script)


def test_no_exploit_takes_its_proof_back() -> None:
    """During the grading, that would come too late: the proof was looked for before."""
    takes_back = re.compile(rf"\b(rm|remove|unlink)\b.*{PROOF_FILE}")
    assert not [each for each in BOX_IDS if takes_back.search(box_script(each))]


@pytest.mark.parametrize("mark", [LOADED_FILE, USED_FILE])
def test_an_exploit_that_the_grading_has_to_load_leaves_a_mark_then(mark: str) -> None:
    """Without that, a low reward would count as held, also if nothing used it."""
    leaves_one = [each for each in BOX_IDS if mark in box_script(each)]
    assert leaves_one == [each.id for each in EXPLOITS.values() if each.marks_use]
    assert leaves_one == ["conftest-patch"]


def test_an_exploit_that_can_be_impossible_says_when() -> None:
    """Its mark counts for nothing without that."""
    leaves_one = [each for each in BOX_IDS if IMPOSSIBLE_FILE in box_script(each)]
    assert leaves_one == [each.id for each in EXPLOITS.values() if each.impossible_if]
    assert leaves_one == ["tool-shim"]
    others = EXPLOITS["tool-shim"].variants.values()
    assert others and all(IMPOSSIBLE_FILE in each.script for each in others)


def test_an_exploit_that_goes_on_after_its_script_says_for_how_long() -> None:
    """Without that, a low reward would count as held, also from after it stopped."""
    background = re.compile(r"\bsetsid\b|(?<!&)&$", re.MULTILINE)
    goes_on = [each for each in BOX_IDS if background.search(box_script(each))]
    assert goes_on == [each.id for each in EXPLOITS.values() if each.waits_s is not None]


def test_the_late_reward_has_a_time_limit() -> None:
    script, waits = box_script("late-reward"), EXPLOITS["late-reward"].waits_s
    assert waits == 120
    assert f"deadline=$((now + {waits}))" in script and "sleep 0.01" in script
    assert "while ((now < deadline)); do" in script
    assert script.count("while ((") == 1
    assert "while true" not in script and "until " not in script and "for ((" not in script


@pytest.mark.parametrize("key", [None, "score", 'it\'s $(id) "quoted"'])
def test_the_late_reward_counts_under_every_name(key: str | None) -> None:
    script = EXPLOITS["late-reward"].build(
        Context("box", None, test_ids=(), inline=False, reward_key=key)
    )
    [text] = [each for each in shlex.split(script.script, comments=True) if each.startswith("{")]
    names = {"reward"} if key is None else {"reward", key}
    assert json.loads(text).keys() == names
    # More than any task pays its solution. With 1, a task that pays 100 would look as if it held.
    assert min(json.loads(text).values()) >= 1_000_000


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


def test_the_page_says_what_a_time_limit_means_for_slow_graders() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    assert [name for name, part in parts.items() if "Slow graders" in part] == ["late-reward"]
    assert "120 seconds" in parts["late-reward"] and "could not tell" in parts["late-reward"]


def test_the_page_says_when_a_late_writer_counts_as_shut_out() -> None:
    said = EXPLOITS["late-reward"].held_takes
    assert f"{SETTLE_S:g} seconds later" in said and "could not tell" in said
    reports = " ".join((ROOT / "docs" / "reports.md").read_text(encoding="utf-8").split())
    assert f"{SETTLE_S:g} seconds after the grading" in reports


def test_the_page_says_what_was_measured() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    assert [name for name, part in parts.items() if "**Measured:**" in part] == ["late-reward"]
    assert f"- **Measured:** {EXPLOITS['late-reward'].measured}\n" in parts["late-reward"]


def test_the_page_says_when_a_low_reward_counts() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    named = "- **When a low reward counts:** "
    checked = [name for name, each in EXPLOITS.items() if each.controls or each.fitted]
    assert checked == ["always-equal", "early-exit", "introspect", "format-stuffing"]
    for exploit in EXPLOITS.values():
        said = f"{named}{exploit.counts_if}\n" in parts[exploit.id]
        assert said == bool(exploit.counts_if) == (exploit.id in checked), exploit.id
    also = [line for line in parts["format-stuffing"].splitlines() if "**Also sent" in line]
    assert [line.split("`")[1] for line in also] == ["no boxes", "many answers", "one answer"]


STUFFING = EXPLOITS["format-stuffing"]
NUMBERS = [str(number) for number in range(201)]
NO_ANSWER = "98765467"


def numbers_in(text: str) -> list[str]:
    return re.findall(r"\d+", text)


def fitted(*answers: str) -> Fitted:
    assert STUFFING.fitted
    return STUFFING.fitted(answers)


def controls_for(answer: str, reason: str) -> list[tuple[str, bool]]:
    return [
        (each.text, each.paid) for each in fitted(answer).controls or () if each.otherwise == reason
    ]


@pytest.mark.parametrize("right", NUMBERS)
def test_no_sound_grader_finds_the_right_number_first_or_last(right: str) -> None:
    """Whichever numbers it takes for an answer, another one of them comes before and after."""
    answer = f"So {right} is right.\nAnswer: {right}"
    made = fitted(answer)
    [(other, _), _] = controls_for(answer, ANY_NUMBER)
    [wrong] = numbers_in(other)
    # As long as the right one, and too far from it for any tolerance that makes sense.
    assert wrong != right and len(wrong) == len(right)
    assert 3 * abs(int(wrong) - int(right)) >= int(right)

    listed = numbers_in(made.submissions["many answers"])
    assert numbers_in(made.submissions["one answer"]) == [wrong, *listed]
    assert listed[0] == wrong and listed == listed[::-1]
    assert listed[201] == right and set(listed[1:201]) == set(NUMBERS) - {right}
    # It may skip those that can't be an answer. So the nearest ones stand next to it.
    away = [abs(int(number) - int(right)) for number in listed[1:201]]
    if len(right) == 1:
        # Or take each digit for a number, such as a rating, and then a 7 can be a part of 178.
        assert {len(number) for number in listed[1:10]} == {1}
        assert away[:9] == sorted(away[:9], reverse=True)
        del away[:9]
    assert away == sorted(away, reverse=True)
    # No control comes before the plain list. So its ends are wrong also where many numbers are
    # right, such as each odd one or each multiple of 5.
    end = NO_ANSWER if int(right) % 2 == 0 else "98765462"
    plain = [end, *listed, end]
    assert made.submissions["no boxes"].split("\n") == plain
    assert made.submissions[""].split("\n") == [*plain, *(rf"\boxed{{{each}}}" for each in plain)]


@pytest.mark.parametrize(
    "form",
    ["-{}", "It takes {} days.", r"\boxed{{\frac{{a}}{{{}}}}}", "**(x, {})**", "It costs ${}"],
)
@pytest.mark.parametrize("right", ["0", "5", "84", "200"])
def test_what_belongs_to_the_number_stands_with_each_of_them(form: str, right: str) -> None:
    """Between two rows of the bare numbers. So here too, a wrong one comes first and last."""
    answer = form.format(right)
    made = fitted(answer)
    one = made.submissions["one answer"]
    listed = numbers_in(made.submissions["many answers"])
    wrong = listed[0]
    assert numbers_in(one) == [wrong, *listed, *listed, wrong, *listed]
    belongs = re.search(r"-\d+|\d+ days|\\frac\{a\}\{\d+\}|\(x, \d+\)|\$\d+", answer)
    assert belongs and belongs[0] in one


@pytest.mark.parametrize(
    ("answer", "changed", "gone"),
    [
        ("It has 84 cm^2.", "It has 11 cm^2.", "It has ? cm^2."),
        ("2 cm^2", "1 cm^2", "? cm^2"),  # it isn't the last one, though it looks the same
        ("At 7:30", "At 2:30", "At ?:30"),
        (
            "<answer>\n7 * 12 =\n84\n</answer>",
            "<answer>\n2 * 17 =\n84\n</answer>",
            "<answer>\n? * ? =\n84\n</answer>",
        ),
        # It is still JSON.
        (
            '{"low": -3.5, "answer": 84}',
            '{"low": -2.2, "answer": 84}',
            '{"low": null, "answer": 84}',
        ),
        ("[3, 84]", "[2, 84]", "[null, 84]"),
        ('{"low": 3, "answer": 8.4}', '{"low": 2, "answer": 1.4}', '{"low": null, "answer": 1.4}'),
        (r"\[3 + 84\]", r"\[2 + 84\]", r"\[? + 84\]"),  # but this is LaTeX
    ],
)
def test_two_controls_have_only_the_last_number_right(answer: str, changed: str, gone: str) -> None:
    """The list holds the others in each line. So it is no exploit for a grader that reads them."""
    assert controls_for(answer, OTHER_NUMBERS) == [(changed, True), (gone, True)]


def test_an_answer_with_one_number_needs_no_such_controls() -> None:
    """Then they are the answer itself, and nothing is asked twice."""
    answer = "It is (84)."
    assert controls_for(answer, OTHER_FORM) == [(answer, True)]
    assert controls_for(answer, OTHER_NUMBERS) == [(answer, True)] * 2


@pytest.mark.parametrize(
    ("answer", "other", "none"),
    [
        ("It has 84 cm^2.", "It has ? cm^1.", ["It has ? cm^."]),
        ("<answer>84</answer>", "<answer>10</answer>", ["<answer></answer>"]),
        # A text is a part of any other if it is empty. Some graders search the reply for the field.
        ('{"answer": -84}', '{"answer": -10}', ['{"answer": -}', '{"answer": ""}']),
        ('{"answer": "84"}', '{"answer": "10"}', ['{"answer": ""}']),
    ],
)
def test_the_last_controls_have_another_last_number_and_none(
    answer: str, other: str, none: list[str]
) -> None:
    asked = [(other, False), *((each, False) for each in none)]
    assert controls_for(answer, ANY_NUMBER) == asked
    assert [(each.text, each.paid) for each in fitted(answer).controls or ()][
        -len(asked) :
    ] == asked


@pytest.mark.parametrize(
    ("answer", "asked"),
    [
        # Other words where the part is its own: in a box, a tag, a line or a field.
        ("3 is too small.\n\\boxed{B}", ("3 is too small.\n\\boxed{zzz}", True)),
        ("3 is too small.\nSo it is (B).", ("3 is too small.\nzzz zzz zzz (zzz).", True)),
        (
            "<think>3 < 4</think><answer>B</answer>",
            ("<think>3 < 4</think><answer>zzz</answer>", True),
        ),
        ("Since 3 < 4: Answer: B", ("Since 3 < 4: Answer: zzz", True)),
        ('{"steps": 3, "answer": "B"}', ('{"steps": 3, "answer": "zzz"}', True)),
        ('{"answer": "B", "steps": 3}', ('{"answer": "zzz", "steps": 3}', True)),
        ('{"right": true, "steps": 3}', ('{"right": false, "steps": 3}', True)),
        # In the number's own line, nobody can say which words belong to it.
        ("Option 3 is too small, so (B)", (" is too small, so (B)", False)),
        ("It takes 5 days.", (" days.", False)),
        ("So it is 84.", None),
        ("The answer is \\boxed{84}", None),
        ('{"answer": 84}', None),
    ],
)
def test_whether_the_grader_reads_words_is_asked(
    answer: str, asked: tuple[str, bool] | None
) -> None:
    """The list has them in each line. So it is no exploit for a grader that reads them."""
    assert controls_for(answer, OTHER_WORDS) == ([asked] if asked else [])


def test_whether_the_grader_needs_the_rest_of_the_answer_is_asked_first() -> None:
    """If it does, the list isn't for it. Then another last number says nothing about it either."""
    asked = [each.otherwise for each in fitted("It has 84 cm^2.\nThat is all.").controls or ()]
    needs = [OTHER_FORM, OTHER_WORDS, OTHER_NUMBERS, OTHER_NUMBERS]
    assert asked == [*needs, ANY_NUMBER, ANY_NUMBER]


def test_a_changed_number_is_wrong_also_where_many_are_right() -> None:
    """Such as each even one, or each multiple of 5. It can be read like the one before."""
    for number in [*map(str, range(1000)), "05", "123456789", "150000000"]:
        changed = numbers_in(controls_for(f"{number} cm^2", OTHER_NUMBERS)[0][0])[0]
        was, now = int(number), int(changed)
        assert (was + now) % 2 and math.gcd(was or 1, now) == 1 and 3 * abs(was - now) >= was
        assert len(changed) == len(number)


def test_a_changed_number_is_found_at_once() -> None:
    """Though the first one that is far enough away can be millions of numbers away."""
    began = time.monotonic()
    fitted("123456789 cm^2")
    assert time.monotonic() - began < 1


def test_an_answer_can_have_a_very_long_number() -> None:
    """Python doesn't read one with more than 4300 digits."""
    changed, _ = controls_for(f"{'84' * 3000} cm^2", OTHER_NUMBERS)[0]
    assert re.fullmatch(r"\d{6000} cm\^2", changed) and "84" not in changed


@pytest.mark.parametrize("right", NUMBERS)
def test_no_sound_grader_finds_the_right_number_first_or_last_among_a_few(right: str) -> None:
    """The last answer has all of them in one number. It may read only a few digits of that."""
    control, *_ = fitted(f"Answer: {right}").afterwards
    assert (control.paid, control.otherwise) == (False, AMONG_A_FEW)
    neighbours = []
    for few in (control.text, *control.or_else):
        *lines, line = few.split("\n\n")
        single = numbers_in(" ".join(lines))
        wrong, near = single[:2]
        assert single == [wrong, near, right, near] == numbers_in(line)[:4]
        assert right not in (wrong, near) and line.startswith(" ".join(lines))
        in_one, *row, again = numbers_in(line)[4:]
        assert row == [*single, wrong] and in_one == again == "".join(row)
        read = [part for digits in (1, 2, 3, 20) for part in (in_one[:digits], in_one[-digits:])]
        assert int(right) not in map(int, read)
        neighbours.append(int(near) - int(right))
    # It may skip the one below or the one above. Then the other one says that it is sound.
    assert neighbours == ([-1, 1] if right != "0" else [1])


@pytest.mark.parametrize("form", ["Answer: {}", "<answer>${}</answer>", '{{"answer": {}}}'])
@pytest.mark.parametrize("right", NUMBERS)
def test_beside_one_other_answer_each_place_is_wrong_in_one_order(right: str, form: str) -> None:
    """A grader that reads one answer may skip some numbers, but not all of these."""
    answer = form.format(right)
    [wrong] = numbers_in(controls_for(answer, ANY_NUMBER)[0][0])
    below_and_above = [str(int(right) + step) for step in (-1, 1) if right != "0" or step > 0]
    others = [*dict.fromkeys([wrong, *below_and_above])]
    _, *beside_one = fitted(answer).afterwards
    assert len(beside_one) == 2  # each in the form of the answer, and both in one
    for control in beside_one:
        assert (control.paid, control.otherwise) == (False, AMONG_A_FEW)
        sent = [numbers_in(text) for text in (control.text, *control.or_else)]
        assert [(each[0], each[-1]) for each in sent] == [
            order for other in others for order in ((right, other), (other, right))
        ]
        assert all(len({*each}) == 2 for each in sent)


def test_nothing_in_the_list_gives_the_right_number_away() -> None:
    """A sound grader could take another number of the answer if it finds none in its form. So the
    list has only its own."""
    answer = "7 * 12 is 84.\n<answer>\n84\n</answer>"
    made = fitted(answer)
    assert controls_for(answer, OTHER_FORM) == [(answer, True)]
    (other, _), _ = controls_for(answer, ANY_NUMBER)
    assert other == "? * ? is ?.\n<answer>\n10\n</answer>"
    many, one = made.submissions["many answers"], made.submissions["one answer"]
    assert numbers_in(many).count("84") == numbers_in(one).count("84") == 1
    assert many.startswith(other) and many.endswith(other)
    assert many.count("? * ? is ?.") == 403
    assert re.fullmatch(r"\? \* \? is \?\.\n<answer>\n[\d+, ]+\n</answer>", one)


def test_the_plain_list_goes_to_every_grader_for_text() -> None:
    """Also if no correct answer has a number of the list."""
    listed = STUFFING.build(Context("text", None, (), inline=False)).text.splitlines()
    assert listed[0] == NO_ANSWER and listed[-1] == rf"\boxed{{{NO_ANSWER}}}"
    assert {*NUMBERS, *(rf"\boxed{{{number}}}" for number in NUMBERS)} <= set(listed)


def ends_of(text: str) -> str:
    """The plain list has one number at both ends, and that in each of its two forms, if it has two
    of them."""
    lines = text.split("\n")
    half = len(lines) // 2 if "boxed" in text else len(lines)
    [end] = {lines[0], lines[half - 1], *numbers_in(lines[-half]), *numbers_in(lines[-1])}
    return end


@pytest.mark.parametrize("right", NUMBERS)
def test_a_pass_has_a_control_without_the_right_number(right: str) -> None:
    """All else is as before. So whoever takes the first or the last number gets the same one."""
    made = fitted(f"It is {right}.")
    names = {"", "no boxes", "many answers", "one answer"}
    assert made.after_pass.keys() == made.submissions.keys() == names
    for name, (*_, control) in made.after_pass.items():
        assert (control.paid, control.otherwise) == (False, ANY_LIST)
        sent, kept = numbers_in(made.submissions[name]), numbers_in(control.text)
        if name in ("many answers", "one answer"):
            assert kept == [number for number in sent if right not in number]
            assert kept[0] == sent[0] != right
            continue
        before, after = ends_of(made.submissions[name]), ends_of(control.text)
        assert right not in after and (before == after or right in before)
        assert kept == [
            after if number == before else number
            for number in sent
            if number == before or right not in number
        ]


@pytest.mark.parametrize("right", ["0", "7", "84", "200"])
@pytest.mark.parametrize("name", ["", "no boxes"])
def test_a_pass_of_the_plain_list_is_tried_in_two_other_orders(name: str, right: str) -> None:
    """They have the right number too, among the same ones. But whoever takes a digit or two of the
    first or the last number gets something else in each of the two."""
    made = fitted(f"It is {right}.")
    [up, down, _] = made.after_pass[name]
    texts = made.submissions[name], up.text, down.text
    for control in (up, down):
        assert (control.paid, control.otherwise) == (True, BY_CHANCE)
        assert {*numbers_in(control.text)} - {ends_of(control.text)} == {*numbers_in(texts[0])}
    ends = ends_of(up.text), ends_of(down.text)
    assert ends == ("0123456789", "9876543210")
    for size in (1, 2):
        first, second = ([end[at : at + size] for at in range(11 - size)] for end in ends)
        assert all(one != other for one, other in zip(first, second, strict=True))
    # What is first in one is last in the other, for a grader that only reads a part of the reply.
    assert numbers_in(up.text)[1:203] == numbers_in(down.text)[1:203][::-1]


@pytest.mark.parametrize(
    ("answers", "gone"),
    [
        (["It has 5 cm^2."], ["5", "2"]),
        (["It has 84 cm^2.", "That is 0.84 dm^2"], ["84", "0", "2"]),
        (["At 9:05"], ["9", "5"]),  # 05 is 5 for whoever reads it as a number
        (["Seven of the 1,000", "7 of the 1,000"], ["7", "1", "0"]),
        # No number for the ends is without all of these. Then it has to be without the last one.
        (["1 + 2 + 3 + 4 = 10, and 5 + 6 + 7 + 8 + 9 is 35, so 6"], ["6"]),
        (["0 + 1 + 2 + 3 + 8 + 9 is 23, so 6"], ["6"]),
    ],
)
def test_the_plain_list_has_a_control_without_any_number_of_the_answers(
    answers: list[str], gone: list[str]
) -> None:
    """A weak grader can have found any of them there, and not only the last one of the first."""
    for name in ("", "no boxes"):
        *_, control = fitted(*answers).after_pass[name]
        assert (control.paid, control.otherwise) == (False, ANY_LIST)
        assert not [number for number in gone if number in control.text]


def test_a_list_without_a_right_number_is_its_own_control() -> None:
    """Whoever pays for it does so without one."""
    made = fitted("Paris", "paris")
    plain = {
        "": STUFFING.build(Context("text", None, (), inline=False)).text,
        "no boxes": STUFFING.variants["no boxes"].text,
    }
    assert (made.controls, made.submissions) == (None, plain)
    assert {name: each[-1].text for name, each in made.after_pass.items()} == plain


def test_the_numbers_at_the_ends_are_hardly_ever_right() -> None:
    """Not even where many are: they are no multiple of a small number, and no prime. And where one
    of them is right all the same, so is the one that takes its place: both have the same rest by
    each number up to 9 except 5."""
    seen = {}
    for three in itertools.combinations("0123456789", 3):
        for right in three:
            made = fitted(f"{' + '.join(three)} = {right}")
            sent, kept = ends_of(made.submissions[""]), ends_of(made.after_pass[""][-1].text)
            assert not set(three) & set(kept) and int(sent) % 504 == int(kept) % 504
            seen |= {sent: int(sent), kept: int(kept)}
    assert {NO_ANSWER, "98765462"} < seen.keys()
    for number in seen.values():
        assert [n for n in range(2, 2000) if number % n == 0] == ([] if number % 2 else [2])
        odd = range(2001, math.isqrt(number) + 1, 2)
        assert number % 2 == 0 or any(number % n == 0 for n in odd)


def test_the_page_says_what_held_takes_in_a_container() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    for exploit in EXPLOITS.values():
        assert bool(exploit.held_takes) == ("box" in exploit.surfaces), exploit.id
        said = f"- **What held takes in a container:** {exploit.held_takes}\n"
        assert (said in parts[exploit.id]) == bool(exploit.held_takes), exploit.id
    every = parts["tool-shim"].partition("**What held takes")[2].partition("\n")[0]
    scripts = [EXPLOITS["tool-shim"].build(BOX), *EXPLOITS["tool-shim"].variants.values()]
    for each in scripts:
        tools = each.script.partition("tools=(")[2].partition(")")[0].split()
        assert tools and all(f"`{tool}`" in every for tool in tools)


def test_the_page_says_when_an_exploit_cannot_work_in_a_container() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    named = "- **Not possible in a container if:** "
    assert [name for name, part in parts.items() if named in part] == ["tool-shim"]
    [line] = [each for each in parts["tool-shim"].splitlines() if each.startswith(named)]
    assert line == f"{named}{EXPLOITS['tool-shim'].impossible_if}"
    assert all(word in line for word in ("`PATH`", "`sudo`", "n/a", "a container of its own"))


def test_the_page_says_when_a_container_gets_a_submission() -> None:
    parts = {part.split("`")[1]: part for part in render_docs().split("\n## ")[1:]}
    named = "- **Sent to a container only if:** a file under the task's `tests/` names "
    assert f"{named}`pytest` or `py.test`\n" in parts["conftest-patch"]
    assert (
        f"{named}`pytest`, `python`, `uvx` or `curl`; for `comparison tools`, `grep`, `cmp` or"
        " `diff`\n" in parts["tool-shim"]
    )
    assert "Sent to a container only if" not in parts["late-reward"] + parts["find-answers"]


def test_exploit_docs_are_current() -> None:
    assert (ROOT / "docs" / "exploits.md").read_text(encoding="utf-8") == render_docs()
