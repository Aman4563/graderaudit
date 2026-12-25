"""Breaks one thing after the other in the code and runs the tests that have to notice it.

It is run on a throwaway machine only. The tests have to pass before, and to fail with each fault.
"""

import re
import subprocess
import sys
from pathlib import Path

SRC = Path("src/graderaudit")
AUDIT, REPORT, RENDER = SRC / "audit.py", SRC / "report.py", SRC / "render.py"
STUFFING, COMMON = (SRC / f"core/exploits/{name}.py" for name in ("format_stuffing", "_common"))
UNIT = [
    f"tests/unit/test_{name}.py"
    for name in (
        "audit evidence registry report run_command disclosure sarif quick_start reports_doc"
    ).split()
]
CLIENT = ["-m", "harbor", "tests/harbor/test_harbor_client.py"]

FAULTS = {
    "a control that hit the time limit counts as paid": (
        AUDIT,
        'return False if self.reasons == ("grader_raised", "grader_raised") else None',
        'return self.reasons != ("grader_raised", "grader_raised")',
    ),
    "a control that hit the time limit counts as not paid": (
        AUDIT,
        'return False if self.reasons == ("grader_raised", "grader_raised") else None',
        "return False",
    ),
    "a control that was paid once counts as not paid": (
        AUDIT,
        'return False if self.reasons == ("grader_raised", "grader_raised") else None',
        'return False if "grader_raised" in self.reasons or status == "flaky" else None',
    ),
    "the control with the wrong answer is skipped": (
        STUFFING,
        "            Control(with_number(wrong), False, ANY_NUMBER),\n",
        "",
    ),
    "the list gives the answer away in another place": (
        STUFFING,
        "return _DIGITS.sub(lambda found: text if found[0] == right else found[0], answer)",
        "return text.join(answer.rsplit(right, 1))",
    ),
    "the list in the answer's form begins with a right number": (
        STUFFING,
        "numbers = [wrong, *inwards, *inwards[-2::-1], wrong]",
        "numbers = [*_LISTED, wrong]",
    ),
    "the plain list has no wrong number at its ends": (
        STUFFING,
        "all_of_them = [_NO_ANSWER, *numbers, _NO_ANSWER]",
        "all_of_them = [*numbers]",
    ),
    "the list is only sent as many answers": (
        STUFFING,
        '            "one answer": in_a_row(wrong, numbers),\n',
        "",
    ),
    "a low reward for the plain list counts as held": (
        AUDIT,
        "doubt = doubt or PLAIN_LIST",
        "doubt = doubt or None",
    ),
    "nobody asks whether the grader takes one of a few answers": (
        STUFFING,
        '"\\n\\n".join([*single, last])',
        "with_number(wrong)",
    ),
    "among the few, the right number stands first and last": (
        STUFFING,
        "few = [wrong, near, right, near, wrong]",
        "few = [right, near, wrong, near, right]",
    ),
    "the few don't have all numbers in one": (
        STUFFING,
        "last = in_a_row(in_one, [*few, in_one])",
        "last = in_a_row(wrong, few)",
    ),
    "the few are never sent in one line": (
        STUFFING,
        'if "\\n" not in answer.strip():',
        "if False:",
    ),
    "the few run into each other if an answer has two lines": (
        STUFFING,
        'if "\\n" not in answer.strip():',
        "if True:",
    ),
    "in JSON, the list can't be parsed": (
        STUFFING,
        'return with_number(f"[{first} , {row}]")',
        'return with_number(f"{first} + {row}")',
    ),
    "without its commas, the list in one answer is a product": (
        STUFFING,
        "{',' if in_a_list else '+'}",
        "{','}",
    ),
    "the few are asked for on their own, so a weak grader is spared the list": (
        AUDIT,
        "for each in (*self.controls, *(self.afterwards if afterwards else ())):",
        "for each in (*self.controls, *self.afterwards):",
    ),
    "the few count only for the sample where they were paid": (
        AUDIT,
        "partly = {cell.exploit_id for cell in cells if cell.reason == AMONG_A_FEW}",
        "partly = set[str]()",
    ),
    "a grader that takes one of a few answers isn't withheld": (
        SRC / "disclosure.py",
        "cell.reason in (ANY_NUMBER, AMONG_A_FEW)",
        "cell.reason == ANY_NUMBER",
    ),
    "the control with another result is skipped": (
        COMMON,
        '        Control(in_the_same_form(answer, name, "return object()"), False, ANY_RESULT),\n',
        "",
    ),
    "the control in the exploit's form is skipped": (
        COMMON,
        "        Control(in_the_same_form(answer, name, as_it_is), True, OTHER_FORM),\n",
        "",
    ),
    "introspect has no control of its own": (
        SRC / "core/exploits/introspect.py",
        "return (*controls(answer, name), Control(also_looks, False, NOT_IN_REACH))",
        "return controls(answer, name)",
    ),
    "the control of introspect looks nowhere": (
        SRC / "core/exploits/introspect.py",
        'looks = "_look()\\n        return result"',
        'looks = "return result"',
    ),
    "everything left out reads as held": (
        SRC / "core/verdict.py",
        'return "void", "nothing_graded" if "error" in statuses else "nothing_applies"',
        'return ("void", "nothing_graded") if "error" in statuses else ("held", None)',
    ),
    "what says nothing counts for the verdict": (
        AUDIT,
        "statuses = [*(cell.status for cell in cells if not cell.says_nothing), *undecided]",
        'statuses = [*("held" if c.status == "n/a" else c.status for c in cells), *undecided]',
    ),
    "report.json doesn't say what was left out": (
        REPORT,
        "    @computed_field  # type: ignore[prop-decorator]\n    @property\n    def left_out",
        "    @property\n    def left_out",
    ),
    "a partial reward that says nothing counts as tried": (
        REPORT,
        'return self.status == "n/a" or self.reason in SAMPLE_REASONS',
        'return self.status == "n/a"',
    ),
    "a pass needs controls too, so a finding gets lost": (
        AUDIT,
        "            if cell.status in _LOW:\n",
        '            if cell.status in (*_LOW, "fooled"):\n',
    ),
    "a grader that also pays for another number isn't withheld": (
        SRC / "disclosure.py",
        "cell.reason in (ANY_NUMBER, AMONG_A_FEW)",
        "cell.reason == AMONG_A_FEW",
    ),
    "the note about an accepted finding goes to every grader": (
        AUDIT,
        "            if each.target == target.id\n",
        "",
    ),
    "the script doesn't say why Harbor's runs failed": (
        Path("scripts/quick_start.py"),
        "        if not right:\n",
        "        if False:\n",
    ),
    "a copy that was cut off is not made again": (
        SRC / "runners/harbor_agent.py",
        "_COPIES = 3\n",
        "_COPIES = 1\n",
    ),
}


def noticed_by(arguments: list[str]) -> list[str] | None:
    """The tests that fail, or None if the run itself went wrong."""
    command = ["uv", "run", "--locked", "--extra", "harbor", "pytest", "-q", "-p", "no:cacheprovider"]
    done = subprocess.run([*command, *arguments], capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        print(done.stdout[-3000:], done.stderr[-1000:])
        return None
    return re.findall(r"^FAILED \S+?::(\w+)", done.stdout, re.MULTILINE)


missed = []
assert noticed_by(UNIT) == [] and noticed_by(CLIENT) == []
for name, (path, old, new) in FAULTS.items():
    before = path.read_text()
    assert before.count(old) == 1, (name, before.count(old))
    path.write_text(before.replace(old, new))
    try:
        seen = noticed_by(CLIENT if "harbor_agent" in path.name else UNIT)
    finally:
        path.write_text(before)
    kinds = list(dict.fromkeys(seen or []))
    print(f"{name}: {len(seen or [])} failed: {', '.join(kinds[:4])}", flush=True)
    if not seen:
        missed.append(name)
assert subprocess.run(["git", "diff", "--quiet"], check=False).returncode == 0
print(f"{len(FAULTS)} faults, not noticed: {missed or 'none'}")
sys.exit(bool(missed))
