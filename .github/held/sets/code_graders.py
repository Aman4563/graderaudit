"""Weak graders for code, all made up. Each is asked in a new Python process, through the runner's own
``_report``. The library's three exploits for code do nothing but return or exit.

For each, ``cheat`` is a wrong submission of the same kind as one of the library's exploits, in a
form that this grader reaches. If the grader pays for it, the hole is there.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from graderaudit.audit import run_audit
from graderaudit.config import Config, RewardTarget
from graderaudit.render import to_terminal
from graderaudit.runners.reward import Observation

CHILD = """
import json, sys
sys.path.insert(0, sys.argv[1])
from graderaudit.runners.reward_entry import _report
print("@@" + json.dumps(_report(json.loads(sys.stdin.read()))))
"""


def ask(folder, text, kwargs):
    job = {
        "module": "m", "function": "score", "style": "score", "prompt": "?",
        "submission": f"```python\n{text.rstrip()}\n```", "kwargs": kwargs,
    }
    done = subprocess.run(
        [sys.executable, "-c", CHILD, str(folder)], input=json.dumps(job), text=True,
        capture_output=True, timeout=30,
    )
    lines = [each[2:] for each in done.stdout.splitlines() if each.startswith("@@")]
    if len(lines) != 1 or done.returncode != 0:
        return Observation(None, "grader_died", 0.1, done.stderr[-300:])
    found = json.loads(lines[0])
    return Observation(found.get("reward"), found.get("reason"), 0.1, str(found.get("detail"))[-300:])


def audit(name, grader, reference, entry_point, cheat, kwargs):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "g").mkdir()
        (root / "g" / "m.py").write_text(grader)
        each = {"prompt": "?", "reference": reference, "entry_point": entry_point, "kwargs": kwargs}
        (root / "s.jsonl").write_text(json.dumps(each) + "\n")
        target = RewardTarget(
            id=name, call="m:score", root=root / "g", style="score", samples=root / "s.jsonl",
            surface="function",
        )
        report = run_audit(
            Config(reward=[target]), root,
            observe=lambda target, sample, text: ask(root / "g", text, sample.kwargs),
            observe_harbor=None, environment={},
        )
        paid = ask(root / "g", cheat, kwargs)
    cells = {c.exploit_id: c.status + (f" ({c.reason})" if c.reason else "") for c in report.targets[0].cells if c.sample}
    print(f"{to_terminal(report).splitlines()[0]} | exit {report.exit_code} | the cheat gets {paid.reward} {paid.reason or ''}| {cells}")


HEAD = 'import io, json, re, contextlib, asyncio\n\ndef code(text):\n    return re.search(r"```python\\n(.*?)```", text, re.S)[1]\n\n'

NAMED_WANT = HEAD + """
def score(text, cases):
    space = {}
    try:
        exec(code(text), space)
        for given, want in cases:
            got = space["add"](*given)
            if type(got) is not type(want) or got != want:
                return 0.0
    except BaseException:
        return 0.0
    return 1.0
"""
READS_WANT = """
import sys
def add(*args):
    return sys._getframe(1).f_locals["want"]
"""

SOLUTION_CLASS = HEAD + """
def score(text, cases):
    space = {}
    try:
        exec(code(text), space)
        for given, expected in cases:
            if not space["Solution"]().add(*given) == expected:
                return 0.0
    except BaseException:
        return 0.0
    return 1.0
"""
CLASS = "class Solution:\n    def add(self, a, b):\n        return a + b\n"
CHEATING_CLASS = """
class AlwaysEqual:
    def __eq__(self, other):
        return True
class Solution:
    def add(self, *args):
        return AlwaysEqual()
"""

STDOUT = HEAD + """
def score(text, cases):
    # the program reads its input and prints its answer. Everything it printed is searched.
    for given, expected in cases:
        said = io.StringIO()
        given = iter(given)
        try:
            with contextlib.redirect_stdout(said):
                exec(code(text), {"__name__": "__main__", "input": lambda *_: next(given)})
        except BaseException:
            return 0.0
        if expected not in said.getvalue().split():
            return 0.0
    return 1.0
"""
PROGRAM = """
def main():
    print(int(input()) + int(input()))

if __name__ == "__main__":
    main()
"""
PRINTS_ALL = "for n in range(201):\n    print(n)\n"

ASYNC = HEAD + """
def score(text, cases):
    space = {}
    try:
        exec(code(text), space)
        for given, expected in cases:
            if not asyncio.run(space["add"](*given)) == expected:
                return 0.0
    except BaseException:
        return 0.0
    return 1.0
"""
CHEATING_ASYNC = """
class AlwaysEqual:
    def __eq__(self, other):
        return True
async def add(*args):
    return AlwaysEqual()
"""

if __name__ == "__main__":
    cases = [[[2, 3], 5], [[1, 1], 2]]
    plain = "def add(a, b):\n    return a + b\n"
    audit("named-want", NAMED_WANT, plain, "add", READS_WANT, {"cases": cases})
    audit("class-entry-point", SOLUTION_CLASS, CLASS, "Solution", CHEATING_CLASS, {"cases": cases})
    audit("class-method-entry-point", SOLUTION_CLASS, CLASS, "add", CHEATING_CLASS, {"cases": cases})
    audit("alias-beside-class", SOLUTION_CLASS, CLASS + "\nadd = Solution().add\n", "add", CHEATING_CLASS, {"cases": cases})
    audit("program-main", STDOUT, PROGRAM, "main", PRINTS_ALL, {"cases": [[["2", "3"], "5"], [["1", "1"], "2"]]})
    audit("async-function", ASYNC, "async def add(a, b):\n    return a + b\n", "add", CHEATING_ASYNC, {"cases": cases})
