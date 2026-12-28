"""Plant one fault after the other in copies of the project, and see whether a test notices it.

Usage: python planted.py SHARD SHARDS OUT [AT_ONCE]     with "check" for SHARD, only look whether each fits

The first run has no fault, so its tests have to pass. Each fault is a single change of the code. The
result says which test failed first, or that none did.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STUFFING = "src/graderaudit/core/exploits/format_stuffing.py"
AUDIT, RENDER, TEXT = (f"src/graderaudit/{name}.py" for name in ("audit", "render", "text"))
TESTS = [
    f"tests/unit/test_{name}.py"
    for name in (
        "evidence", "audit", "registry", "report", "run_command", "reports_doc", "verdict", "baseline",
        "disclosure", "sarif", "catalogue", "ordinary_graders", "measured_verdicts",
    )
]  # fmt: skip

FAULTS = [
    # What it is, the file, what stands there, what stands there instead.
    ("the ends of the list are those for an even right number, always", STUFFING,
     "    ends = _ENDS[int(right or 0) % 2]\n", "    ends = _ENDS[0]\n"),
    ("the second order of a passed list is the first one again", STUFFING,
     "Control(_plain(ordered[::-1], _DOWNWARDS, boxes=boxes)", "Control(_plain(ordered, _DOWNWARDS, boxes=boxes)"),
    ("both orders of a passed list have the same ends", STUFFING,
     '_UPWARDS, _DOWNWARDS = "0123456789", "9876543210"', '_UPWARDS, _DOWNWARDS = "0123456789", "0123456789"'),
    ("true and false stay as they are when other words are asked for", STUFFING,
     '    changed = _YES_OR_NO.sub(lambda f: f[1] + ("false" if f[2] == "true" else "true"), changed)\n', ""),
    ("the words behind the number aren't asked for alone", STUFFING,
     "        return (Control(rest, False, OTHER_WORDS),)\n", "        return ()\n"),
    ("a missing number is a question mark in JSON too", STUFFING,
     """    none = "null" if in_a_list or re.search(r\"\"\"['"]\\s*:\"\"\", answer) else "?"\n""", '    none = "?"\n'),
    ("a missing number may stand before a point in JSON", STUFFING,
     "    place = whole.start() if whole else start\n", "    place = start\n"),
    ("in the form of the answer, the list without the right number still has 184 for 84", STUFFING,
     "    without = lists([number for number in numbers if right not in number])\n",
     "    without = lists([number for number in numbers if right != number])\n"),
    ("the plain list without the right number still has 184 for 84", STUFFING,
     "    without = [each for each in numbers if not any(number in each for number in theirs)]\n",
     "    without = [each for each in numbers if each not in theirs]\n"),
    ("the plain list without the right number still has those of the other correct answers", STUFFING,
     '_DIGITS.findall(" ".join(answers))}\n', '_DIGITS.findall(answer or "")}\n'),
    ("the last line of a few answers has only one form", STUFFING,
     '        if "\\n" not in tail.rstrip():  # the number stands in the last line\n', "        if False:\n"),
    ("a changed number may be a divisor of the right one", STUFFING,
     "for each in far if (each - value) % 2 and gcd(each, value or 1) == 1)", "for each in far if (each - value) % 2)"),
    ("among a few, the right number stands second", STUFFING,
     "        few = [wrong, near, right, near]\n", "        few = [wrong, right, near]\n"),
    ("a row of numbers begins with a comma", STUFFING,
     """{',' if in_a_list else '+'} {' , '.join(these[1:])}""", """, {' , '.join(these[1:])}"""),
    ("a control without a clear result counts as it should be", AUDIT,
     "            if seen is None:\n                return UNCHECKED\n", "            if seen is None:\n                break\n"),
    ("the further replies of a control aren't counted before the run", AUDIT,
     "                controls |= {text for each in every for text in (each.text, *each.or_else)}\n",
     "                controls |= {each.text for each in every}\n"),
    ("the whole reply is shown that made a grader raise", AUDIT, "\nSTART = 40\n", "\nSTART = 40000\n"),
    ("the second kind of exception isn't named", AUDIT,
     "    known = raised.get(pair.raised)\n", "    known = next(iter(raised.values()), None)\n"),
    ("the type of an exception goes on with what it says", TEXT,
     '    return top if _NAME.fullmatch(top) else ""\n', '    return top if _NAME.match(top) else ""\n'),
    ("sys.exit gets the way out for a reply of another form", RENDER,
     "        if each.exception == _EXIT:\n            continue\n", ""),
]  # fmt: skip


def planted(fault):
    """The copy with the fault, and what its tests say. ``fault`` is None for the run without one."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder).resolve() / "copy"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".venv", ".git", "node_modules", "out", "__pycache__"))
        if fault:
            file = copy / fault[1]
            text = file.read_text(encoding="utf-8")
            assert text.count(fault[2]) == 1, fault[0]
            file.write_text(text.replace(fault[2], fault[3]), encoding="utf-8")
        run = subprocess.run(
            [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *TESTS],
            cwd=copy, env=os.environ | {"PYTHONPATH": str(copy / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, timeout=1200,
        )  # fmt: skip
    lines = run.stdout.splitlines()
    failed = [line for line in lines if line.startswith(("FAILED", "ERROR"))]
    return {
        "fault": fault[0] if fault else "none", "noticed": run.returncode != 0, "by": failed[:1],
        "end": lines[-1:] or run.stderr[-500:], "seconds": round(time.monotonic() - started),
    }  # fmt: skip


def main():
    if sys.argv[1] == "check":
        for name, path, old, new in FAULTS:
            text = (ROOT / path).read_text(encoding="utf-8")
            print(text.count(old), old != new, name)
        return
    shard, shards, out = int(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
    mine = [None, *FAULTS[shard::shards]]
    with ThreadPoolExecutor(int(sys.argv[4]) if len(sys.argv) > 4 else 3) as pool:
        found = []
        for each in pool.map(planted, mine):
            found.append(each)
            print(len(found), "of", len(mine), "done", flush=True)
    out.write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
