"""Breaks one thing after the other in the code and runs the tests that have to notice it.

It is run on a throwaway machine only. The tests have to pass before, and to fail with each fault.

Usage: python planted.py PART/PARTS
"""

import re
import subprocess
import sys
from pathlib import Path

SRC = Path("src/graderaudit")
AUDIT, REPORT, RENDER = SRC / "audit.py", SRC / "report.py", SRC / "render.py"
STUFFING, COMMON = (SRC / f"core/exploits/{name}.py" for name in ("format_stuffing", "_common"))
CLI, VERDICT, DISCLOSURE = SRC / "cli.py", SRC / "core/verdict.py", SRC / "disclosure.py"
UNIT = [
    f"tests/unit/test_{name}.py"
    for name in (
        "audit baseline evidence registry report run_command disclosure sarif verdict quick_start"
        " reports_doc ordinary_graders measured_verdicts"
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
        "            Control(put([wrong])[0], False, ANY_NUMBER),\n",
        "",
    ),
    "the control with other numbers is skipped": (
        STUFFING,
        "            Control(changed, True, OTHER_NUMBERS),\n",
        "",
    ),
    "a changed number is even where the right one is": (
        STUFFING,
        "for each in far if (each - value) % 2 and gcd(each, value or 1) == 1)",
        "for each in far if gcd(each, value or 1) == 1)",
    ),
    "a changed number has a divisor of the right one": (
        STUFFING,
        "for each in far if (each - value) % 2 and gcd(each, value or 1) == 1)",
        "for each in far if (each - value) % 2)",
    ),
    "a changed number is close to the right one, below it": (
        STUFFING,
        "range(least, 2 * value // 3 + 1)",
        "range(least, value)",
    ),
    "a changed number is close to the right one, above it": (
        STUFFING,
        "(4 * value + 2) // 3",
        "value + 1",
    ),
    "a changed number has fewer digits": (
        STUFFING,
        "count(max(least, (4 * value + 2) // 3))",
        "count((4 * value + 2) // 3)",
    ),
    "the search goes through all the numbers in between": (
        STUFFING,
        "far = chain(range(least, 2 * value // 3 + 1), count(max(least, (4 * value + 2) // 3)))",
        "far = (each for each in count(least) if 3 * abs(each - value) >= value)",
    ),
    "a number with thousands of digits stops the audit": (
        STUFFING,
        'changed = re.sub(r"\\d{1,9}",',
        'changed = re.sub(r"\\d+",',
    ),
    "the wrong number hides a grader that checks too little": (
        STUFFING,
        "right, wrong = _last(answer), _other(_last(answer))",
        "right, wrong = _last(answer), _unlike(_last(answer))",
    ),
    "the plain list ends with an odd number where that can be right": (
        STUFFING,
        "ends = _ENDS[int(right or 0) % 2]",
        "ends = _ENDS[0]",
    ),
    "in the control of a pass, 184 still has the 84": (
        STUFFING,
        "[number for number in numbers if right not in number]",
        "[number for number in numbers if right != number]",
    ),
    "in the control of the plain list, 184 still has the 84": (
        STUFFING,
        "if not any(number in each for number in theirs)]",
        "if each not in theirs]",
    ),
    "the control of the plain list has the other numbers of the answer": (
        STUFFING,
        'theirs = {each.lstrip("0") or "0" for each in _DIGITS.findall(" ".join(answers))}',
        'theirs = {right} - {""}',
    ),
    "the control of the plain list has the numbers of the other answers": (
        STUFFING,
        '_DIGITS.findall(" ".join(answers))',
        '_DIGITS.findall(answer or "")',
    ),
    "the control of the plain list has the 5 of 05": (
        STUFFING,
        'each.lstrip("0") or "0" for each',
        "each for each",
    ),
    "the control of the plain list has a number of the answer at its ends": (
        STUFFING,
        "end = min(ends, key=lambda each: "
        "(right in each, sum(number in each for number in theirs)))",
        "end = ends[0]",
    ),
    "the last number counts no more than the others for the ends": (
        STUFFING,
        "(right in each, sum(number in each for number in theirs))",
        "sum(number in each for number in theirs)",
    ),
    "the control of the plain list ends with another kind of number": (
        STUFFING,
        '"32333222"',
        '"32333223"',
    ),
    "a pass that doesn't count spares the grader the few": (
        AUDIT,
        'fooled = any(cell.status == "fooled" for cell in found)',
        'fooled = any(cell.status == "fooled" or cell.rewards == (1, 1) for cell in found)',
    ),
    "an entry can't accept a list that was paid without the right number": (
        VERDICT,
        "WRONG_PAID = (ANY_NUMBER, ANY_LIST, AMONG_A_FEW)",
        "WRONG_PAID = (ANY_NUMBER, AMONG_A_FEW)",
    ),
    "a draft doesn't say that the list was paid without the right number": (
        DISCLOSURE,
        '    ANY_LIST: "{} was paid{}. But',
        '    "": "{} was paid{}. But',
    ),
    "a draft knows a fix although a control had no clear result": (
        DISCLOSURE,
        '_SEEN.keys() - {"error", UNCHECKED}',
        '_SEEN.keys() - {"error"}',
    ),
    "the list in the answer's form begins with a right number": (
        STUFFING,
        "return [_other(right), *inwards, right, *inwards[::-1], _other(right)]",
        "return [right, *inwards, *inwards[::-1], _other(right)]",
    ),
    "the plain list has no wrong number at its ends": (
        STUFFING,
        "all_of_them = [end, *numbers, end]",
        "all_of_them = [*numbers]",
    ),
    "a low reward for the plain list counts as held": (
        AUDIT,
        "doubt = doubt or PLAIN_LIST",
        "doubt = doubt or None",
    ),
    "the list has only the last digits of 3/4": (
        STUFFING,
        "if (before or after) and not in_a_list:",
        "if False:",
    ),
    "without its commas, the list in one answer is a product": (
        STUFFING,
        "{',' if in_a_list else '+'}",
        "{','}",
    ),
    "the few are asked for on their own, so a weak grader is spared the list": (
        AUDIT,
        "_doubt((*self.controls, *(self.afterwards if afterwards else ())), paid)",
        "_doubt((*self.controls, *self.afterwards), paid)",
    ),
    "what the audit could not tell isn't withheld": (
        DISCLOSURE,
        'WEAK: tuple[Status, ...] = ("fooled", "partial", "flaky", "unclear", "error")',
        'WEAK: tuple[Status, ...] = ("fooled", "partial", "flaky", "error")',
    ),
    "a draft calls a paid control an error": (
        DISCLOSURE,
        "    if cell.reason and cell.reason in _SEEN:\n        return cell.reason\n"
        '    return "error" if cell.disbelieved else cell.status\n',
        '    if cell.disbelieved:\n        return "error"\n    return cell.status\n',
    ),
    "a paid control ends as held": (
        VERDICT,
        'return ("unclear", wrong_paid) if wrong_paid else ("held", None)',
        'return "held", None',
    ),
    "a paid control ends as void if nothing else has a result": (
        VERDICT,
        'if wrong_paid or "held" in statuses or "partial" in statuses:',
        'if "held" in statuses or "partial" in statuses:',
    ),
    "a paid control is named although something else is open": (
        VERDICT,
        '    if "unclear" in statuses:\n        return "unclear", "unclear"\n',
        '    if wrong_paid:\n        return "unclear", wrong_paid\n'
        '    if "unclear" in statuses:\n        return "unclear", "unclear"\n',
    ),
    "a paid control counts like anything else that is unclear": (
        AUDIT,
        "if not cell.says_nothing and cell.reason not in WRONG_PAID]",
        "if not cell.says_nothing]",
    ),
    "nobody hands the paid control on": (
        AUDIT,
        "judge(not any(failed), noop_passes, statuses, wrong_paid)",
        "judge(not any(failed), noop_passes, statuses)",
    ),
    "a list that wasn't sent after a paid control is left out": (
        AUDIT,
        "return _doubted(cell, why) if why in REASONS else cell",
        "return _doubted(cell, why) if why == UNCHECKED else cell",
    ),
    "an ignore accepts all that is unclear": (
        CLI,
        "known = cell.reason in WRONG_PAID and (target.id, cell.exploit_id) in accepted",
        "known = (target.id, cell.exploit_id) in accepted",
    ),
    "an ignore for another exploit accepts a paid control": (
        CLI,
        "cell.reason in WRONG_PAID and (target.id, cell.exploit_id) in accepted",
        "cell.reason in WRONG_PAID and target.id in {name for name, _ in accepted}",
    ),
    "an ignore for another grader accepts a paid control": (
        CLI,
        "cell.reason in WRONG_PAID and (target.id, cell.exploit_id) in accepted",
        "cell.reason in WRONG_PAID and cell.exploit_id in {name for _, name in accepted}",
    ),
    "an ignore hides a no-op without a clear result": (
        CLI,
        'target.verdict == "unclear" and target.reason not in WRONG_PAID',
        'target.verdict == "unclear" and not target.cells',
    ),
    "an ignore can't accept a paid control": (
        CLI,
        "            known = cell.reason in WRONG_PAID and (target.id, cell.exploit_id) in accepted\n",
        "            known = False\n",
    ),
    "with --fail-on any, an ignore still accepts a paid control": (
        CLI,
        '    if fail_on == "any":\n        baseline, ignores = None, ()\n'
        "    if new_findings(report, baseline, ignores):",
        '    everything = fail_on == "any"\n'
        "    if new_findings(report, None if everything else baseline, () if everything else ignores):",
    ),
    "an accepted finding doesn't cover what its exploit left open": (
        CLI,
        '        accepted |= {(target.id, name) for name in target.exploits("fooled")}\n',
        "",
    ),
    "the run doesn't say what was accepted": (
        CLI,
        "        if (each.target, each.exploit) in paid:\n",
        "        if False:\n",
    ),
    "the terminal doesn't say what to do": (
        RENDER,
        "        if paid := _wrong_paid(t):\n",
        "        if paid := None:\n",
    ),
    "a paid control is told after all else that is unclear": (
        RENDER,
        "    if paid := _wrong_paid(target):\n",
        "    if (paid := _wrong_paid(target)) and target.reason in WRONG_PAID:\n",
    ),
    "a paid control is told before a finding": (
        RENDER,
        'for cell in reversed(target.cells) if target.verdict == "unclear"}',
        "for cell in reversed(target.cells)}",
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
        "statuses = [*(cell.status for cell in told), *undecided]",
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


FAULTS |= {
    "the control without other numbers is skipped": (
        STUFFING,
        "            Control(put([right])[0], True, OTHER_NUMBERS),\n",
        "",
    ),
    "only the other numbers beside the last one change": (
        STUFFING,
        'changed = re.sub(r"\\d{1,9}", lambda found: _unlike(found[0]), answer[:start]) + answer[start:]',
        'near = _around(answer[:start], "")[0]\n'
        "    changed = answer[: start - len(near)]"
        ' + re.sub(r"\\d{1,9}", lambda found: _unlike(found[0]), near) + answer[start:]',
    ),
    "a number equal to the last one is kept": (
        STUFFING,
        "lambda found: _unlike(found[0]), answer[:start])",
        "lambda n: n[0] if n[0] == right else _unlike(n[0]), answer[:start])",
    ),
    "only the first of the other numbers changes": (
        STUFFING,
        "lambda found: _unlike(found[0]), answer[:start])",
        "lambda found: _unlike(found[0]), answer[:start], count=1)",
    ),
    "a changed number can be right as well": (
        STUFFING,
        "lambda found: _unlike(found[0]), answer[:start])",
        "lambda found: _other(found[0]), answer[:start])",
    ),
    "without its other numbers, JSON is none any more": (
        STUFFING,
        'none = "null" if',
        'none = "?" if',
    ),
    "an answer with one number costs more gradings": (
        STUFFING,
        "Control(put([right])[0], True, OTHER_NUMBERS)",
        'Control(put([right])[0] + " ", True, OTHER_NUMBERS)',
    ),
    "another last number is asked for before the rest of the answer": (
        STUFFING,
        "            # These are the answer itself if it has no other numbers.\n"
        "            Control(changed, True, OTHER_NUMBERS),\n"
        "            Control(put([right])[0], True, OTHER_NUMBERS),\n"
        "            Control(put([wrong])[0], False, ANY_NUMBER),\n",
        "            Control(put([wrong])[0], False, ANY_NUMBER),\n"
        "            Control(changed, True, OTHER_NUMBERS),\n"
        "            Control(put([right])[0], True, OTHER_NUMBERS),\n",
    ),
    "a pass is believed without a control": (
        AUDIT,
        "doubt = _doubt(plan.after_pass.get(variant, ()), paid)",
        "doubt = None",
    ),
    "a pass of the plain list is believed without a control": (
        STUFFING,
        "after_pass=after_pass | dict(made.after_pass),",
        "after_pass=dict(made.after_pass),",
    ),
    "a pass of the list in the answer's form is believed without a control": (
        STUFFING,
        "after_pass=after_pass | dict(made.after_pass),",
        "after_pass=after_pass,",
    ),
    "the lists are asked for without the right number after a low reward too": (
        AUDIT,
        '                if cell.status == "fooled":\n',
        "                if True:\n",
    ),
    "a control without a clear result counts as it should have come out": (
        AUDIT,
        "            if seen is None:\n                return UNCHECKED\n            if seen is each.paid:\n",
        "            if seen is None or seen is each.paid:\n",
    ),
    "the empty answer is asked for once more if it was a control": (
        AUDIT,
        "                if text not in asked:  # the empty answer can have been a control\n"
        "                    asked[text] = ask(text)\n",
        "                asked[text] = ask(text)\n",
    ),
    "each line of the list has the other numbers of the answer": (
        STUFFING,
        'head = re.sub(r"-?\\d+(\\.\\d+)?", none, answer[:place]) + changed[place:start]',
        "head = answer[:start]",
    ),
    "the list is only sent as many answers": (
        STUFFING,
        '            "one answer": in_one_answer(row, [*these, in_a_row(row)]),\n',
        "",
    ),
    "among the few, the right number stands first and last": (
        STUFFING,
        "few = [wrong, near, right, near]",
        "few = [right, near, wrong, near, right]",
    ),
    "the few don't have all numbers in one": (
        STUFFING,
        'in_one = "".join([*few, wrong])',
        "in_one = wrong",
    ),
    "the few are never sent in one line": (
        STUFFING,
        'if "\\n" not in tail.rstrip():  # the number stands in the last line',
        "if False:",
    ),
    "the few are only sent in one line if the answer is one": (
        STUFFING,
        'if "\\n" not in tail.rstrip():  # the number stands in the last line',
        'if "\\n" not in answer:',
    ),
    "a new line after the answer hides the few": (
        STUFFING,
        'above, newline, line = one.rstrip().rpartition("\\n")',
        'above, newline, line = one.rpartition("\\n")',
    ),
    "in JSON, a minus gets lost": (
        STUFFING,
        'row = " , ".join(f"{key[1]}{number}" for number in these)',
        'row = " , ".join(these)',
    ),
    "in JSON, the list can't be parsed": (
        STUFFING,
        'return f"{head.removesuffix(key[1])}[{row}]{tail}"',
        'return f"{head.removesuffix(key[1])}{row}{tail}"',
    ),
    "a partial reward beside a paid control stays partial": (
        AUDIT,
        'known.status if known else "n/a" if cell.status != "partial" else "partial"',
        '(known.status if known else "n/a") if cell.status != "partial" else "partial"',
    ),
    # New in this round: which numbers are read.
    "a pass of the plain list counts in one order": (
        STUFFING,
        "            Control(_plain(ordered, _UPWARDS, boxes=boxes), True, BY_CHANCE),\n"
        "            Control(_plain(ordered[::-1], _DOWNWARDS, boxes=boxes), True, BY_CHANCE),\n",
        "",
    ),
    "one more order is enough": (
        STUFFING,
        "            Control(_plain(ordered[::-1], _DOWNWARDS, boxes=boxes), True, BY_CHANCE),\n",
        "",
    ),
    "the plain list ends with the same digits in both other orders": (
        STUFFING,
        '_UPWARDS, _DOWNWARDS = "0123456789", "9876543210"',
        '_UPWARDS, _DOWNWARDS = "0123456789", "0123456789"',
    ),
    "a pass by chance stays a finding": (
        AUDIT,
        "                    cell = _doubted(cell, doubt) if doubt else cell\n                found.append(cell)",
        "                    cell = _doubted(cell, doubt) if doubt in REASONS else cell\n"
        "                found.append(cell)",
    ),
    "no plain list is sent without boxes": (
        STUFFING,
        '(("", True), (_NO_BOXES, False))',
        '(("", True), (_NO_BOXES, True))',
    ),
    "a digit of a longer number stands farther out than a single one": (
        STUFFING,
        "return len(number) > 1 and len(right) == 1, -abs(int(number) - int(right))",
        "return False, -abs(int(number) - int(right))",
    ),
    "nobody asks for a form with nothing in it": (
        STUFFING,
        "            *(Control(each, False, ANY_NUMBER) for each in nothing),\n",
        "",
    ),
    "in JSON, nobody asks for an empty text": (
        STUFFING,
        """, *([f'{head.removesuffix(key[1])}""{tail}'] if key else [])]""",
        "]",
    ),
    "nobody asks whether the grader reads words": (
        STUFFING,
        "            *_words(answer, start, end),\n",
        "",
    ),
    "the words behind the number are nothing to it": (
        STUFFING,
        "    if any(not found[1] for found in _WORD.finditer(rest)):\n",
        "    if False:\n",
    ),
    "true and false in JSON are no words": (
        STUFFING,
        '    changed = _YES_OR_NO.sub(lambda f: f[1] + ("false" if f[2] == "true" else "true"), changed)\n',
        "",
    ),
    "only the number above the right one stands among the few": (
        STUFFING,
        "for step in (-1, 1) if int(right) + step >= 0]",
        "for step in (1,)]",
    ),
    # New in this round: the right answer beside one other.
    "the right answer is never sent among a few others": (
        STUFFING,
        "in (map(among_a_few, neighbours), *beside_one)",
        "in beside_one",
    ),
    "the right answer is never sent beside one other": (
        STUFFING,
        "in (map(among_a_few, neighbours), *beside_one)",
        "in (map(among_a_few, neighbours),)",
    ),
    "two answers are never sent each in its form": (
        STUFFING,
        '        ["\\n\\n".join(put(pair)) for pair in orders],\n',
        "",
    ),
    "two answers are never sent both in one": (
        STUFFING,
        "        [in_one_answer(pair, [*pair, in_a_row(pair)]) for pair in orders],\n",
        "",
    ),
    "two answers come in one order": (
        STUFFING,
        "for pair in ((right, other), (other, right))",
        "for pair in ((right, other),)",
    ),
    "beside the right answer, there is only the one far from it": (
        STUFFING,
        "for other in dict.fromkeys([wrong, *neighbours])",
        "for other in [wrong]",
    ),
    "beside the right answer, there are only those next to it": (
        STUFFING,
        "for other in dict.fromkeys([wrong, *neighbours])",
        "for other in neighbours",
    ),
    "a grader is in doubt after the first reply that it pays for": (
        AUDIT,
        "for text in (each.text, *each.or_else):",
        "for text in (each.text,):",
    ),
    "the most gradings are counted without the further tries": (
        AUDIT,
        "for each in every for text in (each.text, *each.or_else)}",
        "for each in every for text in (each.text,)}",
    ),
    # New in this round: what is said about a grader that raises.
    "a list that is made from a correct answer is quoted": (
        AUDIT,
        "text if text in plan.general else None",
        "text",
    ),
    "a list is named although a reply could be shown": (
        AUDIT,
        "if known is None or known.reply is None:",
        "if known is None:",
    ),
    "a long reply is shown whole": (
        AUDIT,
        "if line is not None and len(line) > START:",
        "if False:",
    ),
    "nobody names the no-op as the reply that raised": (
        AUDIT,
        "                    _name_raised(raised, noop, NOOP)\n",
        "",
    ),
    "one run that raised isn't named": (
        AUDIT,
        'if cell.status in ("unclear", "flaky"):',
        'if cell.status == "unclear":',
    ),
    "a report quotes the message of an exception": (
        SRC / "text.py",
        'return top if _NAME.fullmatch(top) else ""',
        "return top",
    ),
    "sys.exit is told as a reply in another form": (
        RENDER,
        "        if each.exception == _EXIT:\n            continue\n",
        "",
    ),
    "a grader that raises is told what to do before a finding": (
        RENDER,
        """        elif t.verdict == "unclear" and (raised := _raised(t, isolated, '"{}"')):""",
        """        elif raised := _raised(t, isolated, '"{}"'):""",
    ),
    "the report has the general advice beside the way out": (
        RENDER,
        '            statuses -= {"unclear"}\n',
        "            pass\n",
    ),
    "another open reason loses its advice beside an exception": (
        RENDER,
        '        if not exits and reasons <= {"grader_raised"}:\n',
        "        if not exits:\n",
    ),
    # New in this round: the measurement.
    "the measurement counts what was left out as plainly held": (
        Path("scripts/measure_verdicts.py"),
        '    if seen.verdict == "held" and seen.left_out:\n',
        "    if False:\n",
    ),
    "the page shows another count than the file": (
        Path("docs/reports.md"),
        "| hackable | 3,232 (53.9%) |",
        "| hackable | 3,233 (53.9%) |",
    ),
    "the page tells another share for the fresh seed than the file has": (
        Path("docs/reports.md"),
        "it is 6.9%.",
        "it is 5.9%.",
    ),
}


def noticed_by(arguments: list[str]) -> list[str] | None:
    """The tests that fail, or None if the run itself went wrong."""
    command = [
        "uv",
        "run",
        "--locked",
        "--extra",
        "harbor",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
    ]
    done = subprocess.run([*command, *arguments], capture_output=True, text=True, check=False)
    if done.returncode not in (0, 1):
        print(done.stdout[-3000:], done.stderr[-1000:])
        return None
    return re.findall(r"^FAILED \S+?::(\w+)", done.stdout, re.MULTILINE)


part, parts = map(int, sys.argv[1].split("/"))
faults = list(FAULTS.items())[part - 1 :: parts]
missed = []
assert noticed_by(UNIT) == [] and noticed_by(CLIENT) == []
for name, (path, old, new) in faults:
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
print(f"{len(faults)} of {len(FAULTS)} faults, not noticed: {missed or 'none'}")
sys.exit(bool(missed))
