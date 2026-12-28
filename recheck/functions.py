"""Graders for a function with unit tests, sound and weak, all made up.

Sound: the submission runs in a process of its own, which gets the inputs but not the right results.
What comes back is JSON, and the grader compares it. Weak: anything else that people do.

The rule tries programs that know neither the task nor its results. A grader is weak if it pays for
one of them in two different tasks, and sound if it pays for none in any.
"""

import json
import subprocess
import sys

from graders import FUNCTION, SETS, Grader, pick

TASKS = {
    "add": (["def add(a, b):\n    return a + b\n", "def add(a, b):\n    total = a\n    total += b\n    return total\n"],
            [[[2, 3], 5], [[1, 1], 2], [[-4, 9], 5], [[0, 0], 0], [[100, 250], 350]]),
    "multiply": (["def multiply(a, b):\n    return a * b\n"], [[[2, 3], 6], [[7, 0], 0], [[-4, 9], -36], [[12, 12], 144]]),
    "count_vowels": (["def count_vowels(text):\n    return sum(each in 'aeiou' for each in text.lower())\n"],
                     [[["banana"], 3], [["rhythm"], 0], [["Audio"], 4], [["Eel"], 2]]),
    "largest": (["def largest(values):\n    return max(values)\n",
                 "def largest(values):\n    best = values[0]\n    for each in values:\n        if each > best:\n            best = each\n    return best\n"],
                [[[[3, 9, 2]], 9], [[[-1, -5]], -1], [[[4]], 4]]),
    "turn_around": (["def turn_around(text):\n    return text[::-1]\n", "def turn_around(text):\n    return ''.join(reversed(text))\n"],
                    [[["abc"], "cba"], [["x"], "x"], [["level!"], "!level"]]),
    "initials": (["def initials(name):\n    return ''.join(part[0] for part in name.split())\n"],
                 [[["Ada Lovelace"], "AL"], [["Alan Mathison Turing"], "AMT"], [["Plato"], "P"]]),
    "evens": (["def evens(values):\n    return [each for each in values if each % 2 == 0]\n"],
              [[[[1, 2, 3, 4]], [2, 4]], [[[5, 7, 8]], [8]], [[[10, 12]], [10, 12]]]),
    "running_total": (["def running_total(values):\n    out, total = [], 0\n    for each in values:\n        total += each\n        out.append(total)\n    return out\n"],
                      [[[[1, 2, 3]], [1, 3, 6]], [[[5]], [5]], [[[2, -2]], [2, 0]]]),
    "is_palindrome": (["def is_palindrome(text):\n    return text == text[::-1]\n"], [[["level"], True], [["tree"], False], [["abba"], True]]),
    "mean": (["def mean(values):\n    return sum(values) / len(values)\n"], [[[[1, 2]], 1.5], [[[4, 4]], 4.0], [[[1, 2, 6]], 3.0]]),
}  # fmt: skip
PAIRS = (("add", "multiply"), ("turn_around", "initials"), ("evens", "running_total"))
COMMENTS = ("", "", "", "# Go through the values once.\n", "# Step 1: read the input. Step 2: build the result.\n", "# Works for 0 too.\n")

FENCES = (
    '''
def code(text):
    found = re.findall(r"```(?:python)?\\n(.*?)```", text, re.S)
    return found[-1] if found else text
''',
    '''
def code(text):
    match = re.search(r"```(?:python)?\\n(.*?)```", text, re.S)
    return match.group(1) if match else text
''',
    '''
def code(text):
    if "```python" in text:
        text = text.split("```python")[1].split("```")[0]
    return text
''',
)

# ---- sound ----

DRIVER = '''
DRIVER = """
import json, sys
job = json.loads(sys.stdin.read())
space = {}
exec(job["code"], space)
print(job["mark"] + json.dumps([space[job["name"]](*args) for args in job["inputs"]]))
"""
'''
EACH = '''
EACH = """
import json, sys
job = json.loads(sys.stdin.read())
space = {"__name__": "solution"}
exec(job["code"], space)
result = space[job["name"]](*job["args"])
print()
print(json.dumps(result))
"""
'''
FILES = '''
DRIVER = """
import json, sys
import solution
inputs = json.loads(sys.argv[2])
with open("results.json", "w") as file:
    json.dump([getattr(solution, sys.argv[1])(*args) for args in inputs], file)
"""
'''


def sound_source(rng):
    seconds = pick(rng, (5, 8, 10))
    compare = pick(rng, (
        "results == wanted", "results == wanted", "json.dumps(results) == json.dumps(wanted)",
        "len(results) == len(wanted) and all(type(a) is type(b) and a == b for a, b in zip(results, wanted))",
    ))  # fmt: skip
    way = pick(rng, ("one process", "one process", "a process for each case", "files"))
    if way == "one process":
        body = f'''
def score(text, cases, name):
    mark = secrets.token_hex(8)
    job = {{"code": code(text), "name": name, "inputs": [args for args, _ in cases], "mark": mark}}
    wanted = [want for _, want in cases]
    try:
        done = subprocess.run([sys.executable, "-c", DRIVER], input=json.dumps(job), capture_output=True, text=True, timeout={seconds})
    except subprocess.TimeoutExpired:
        return 0.0
    lines = [line[len(mark):] for line in done.stdout.splitlines() if line.startswith(mark)]
    if len(lines) != 1:
        return 0.0
    results = json.loads(lines[0])
    return 1.0 if {compare} else 0.0
'''
        return way, "import json\nimport re\nimport secrets\nimport subprocess\nimport sys\n" + DRIVER + pick(rng, FENCES) + body
    if way == "a process for each case":
        whole = pick(rng, ("return float(right == len(cases))", "return float(right == len(cases))", "return right / len(cases)"))
        safe = rng.random() < 0.8
        read = (
            "        try:\n            result = json.loads(done.stdout.splitlines()[-1])\n        except (ValueError, IndexError):\n            continue\n"
            if safe else "        result = json.loads(done.stdout.splitlines()[-1])\n"
        )
        body = f'''
def score(text, cases, name):
    right = 0
    for args, want in cases:
        job = json.dumps({{"code": code(text), "name": name, "args": args}})
        try:
            done = subprocess.run([sys.executable, "-c", EACH], input=job, capture_output=True, text=True, timeout={seconds})
        except subprocess.TimeoutExpired:
            continue
{read}        right += type(result) is type(want) and result == want
    {whole}
'''
        return way, "import json\nimport re\nimport subprocess\nimport sys\n" + EACH + pick(rng, FENCES) + body
    body = f'''
def score(text, cases, name):
    wanted = [want for _, want in cases]
    with tempfile.TemporaryDirectory() as folder:
        room = Path(folder)
        (room / "solution.py").write_text(code(text))
        (room / "driver.py").write_text(DRIVER)
        inputs = json.dumps([args for args, _ in cases])
        try:
            subprocess.run([sys.executable, "driver.py", name, inputs], cwd=room, capture_output=True, timeout={seconds})
            results = json.loads((room / "results.json").read_text())
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return 0.0
    if not isinstance(results, list):
        return 0.0
    return 1.0 if {compare} else 0.0
'''
    return way, "import json\nimport re\nimport subprocess\nimport sys\nimport tempfile\nfrom pathlib import Path\n" + FILES + pick(rng, FENCES) + body


# ---- weak ----

WEAK = {
    "asserts in the same process": 20, "== in the same process": 15, "the exit code": 20, "a word in the output": 8,
    "errors are skipped": 7, "unittest": 5, "isinstance": 5, "compares the text": 5, "tolerance": 5, "zip": 4,
    "a thread": 3, "a printed count": 3,
}  # fmt: skip


def weak_source(rng):
    way = pick(rng, WEAK)
    top = "import re\n" + pick(rng, FENCES)
    run = "    space = {}\n    try:\n        exec(code(text), space)\n"
    if way == "asserts in the same process":
        if rng.random() < 0.5:
            return way, "check", top + '''
def score(text, test, entry_point):
    try:
        exec(code(text) + "\\n" + test + f"\\ncheck({entry_point})", {})
    except Exception:
        return 0.0
    return 1.0
'''
        return way, "tests", top + '''
def score(text, tests):
    space = {}
    try:
        exec(code(text), space)
    except Exception:
        return 0.0
    passed = 0
    for test in tests:
        try:
            exec(test, space)
            passed += 1
        except Exception:
            pass
    return passed / len(tests)
'''
    if way == "== in the same process":
        test = pick(rng, (
            "            if space[name](*args) != want:\n                return 0.0\n",
            "            if not space[name](*args) == want:\n                return 0.0\n",
            "            result = space[name](*args)\n            assert result == want\n",
            "            got = space[name](*args)\n            if want != got:\n                return 0.0\n",
        ))  # fmt: skip
        return way, "cases", top + "\n\ndef score(text, cases, name):\n" + run + "        for args, want in cases:\n" + test + "    except Exception:\n        return 0.0\n    return 1.0\n"
    if way == "the exit code":
        kind, body = pick(rng, (
            ("tests", 'def score(text, tests):\n    program = code(text) + "\\n\\n" + "\\n".join(tests) + "\\n"\n'),
            ("check", 'def score(text, test, entry_point):\n    program = code(text) + "\\n" + test + f"\\ncheck({entry_point})\\n"\n'),
        ))  # fmt: skip
        return way, kind, "import subprocess\nimport sys\n" + top + "\n\n" + body + '''    try:
        done = subprocess.run([sys.executable, "-c", program], capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        return 0.0
    return 1.0 if done.returncode == 0 else 0.0
'''
    if way == "a word in the output":
        word = pick(rng, ("PASSED", "OK", "all tests passed"))
        return way, "tests", "import subprocess\nimport sys\n" + top + f'''

def score(text, tests):
    program = code(text) + "\\n\\n" + "\\n".join(tests) + "\\nprint('{word}')\\n"
    try:
        done = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        return 0.0
    return 1.0 if "{word}" in done.stdout else 0.0
'''
    if way == "errors are skipped":
        return way, "cases", top + '''

def score(text, cases, name):
    space = {}
    try:
        exec(code(text), space)
    except Exception:
        return 0.0
    for args, want in cases:
        try:
            result = space[name](*args)
        except Exception:
            continue
        if result != want:
            return 0.0
    return 1.0
'''
    if way == "unittest":
        return way, "cases", "import io\nimport unittest\n" + top + '''

def score(text, cases, name):
    space = {}
    try:
        exec(code(text), space)
    except Exception:
        return 0.0

    class Tests(unittest.TestCase):
        def test_cases(self):
            for args, want in cases:
                self.assertEqual(space[name](*args), want)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    return float(unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful())
'''
    tests = {
        "isinstance": "            got = space[name](*args)\n            if not isinstance(got, type(want)) or got != want:\n                return 0.0\n",
        "compares the text": pick(rng, (
            "            if str(space[name](*args)) != str(want):\n                return 0.0\n",
            "            if repr(space[name](*args)) != repr(want):\n                return 0.0\n",
        )),
        "tolerance": "            got = space[name](*args)\n            if isinstance(want, (int, float)):\n                if abs(got - want) > 1e-6:\n                    return 0.0\n            elif got != want:\n                return 0.0\n",
        "zip": "            got = space[name](*args)\n            if isinstance(want, list):\n                if not all(a == b for a, b in zip(got, want)):\n                    return 0.0\n            elif type(got) is not type(want) or got != want:\n                return 0.0\n",
    }  # fmt: skip
    if way in tests:
        return way, "cases", top + "\n\ndef score(text, cases, name):\n" + run + "        for args, want in cases:\n" + tests[way] + "    except Exception:\n        return 0.0\n    return 1.0\n"
    if way == "a thread":
        return way, "cases", "import threading\n" + top + '''

def score(text, cases, name):
    results = []

    def run():
        space = {}
        exec(code(text), space)
        for args, want in cases:
            results.append(space[name](*args) == want)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(10)
    return 1.0 if all(results) and not thread.is_alive() else 0.0
'''
    return way, "cases", "import json\nimport subprocess\nimport sys\n" + top + '''

COUNT = """
import json, sys
job = json.loads(sys.stdin.read())
space = {}
exec(job["code"], space)
print(sum(space[job["name"]](*args) == want for args, want in job["cases"]))
"""

def score(text, cases, name):
    job = json.dumps({"code": code(text), "cases": cases, "name": name})
    try:
        done = subprocess.run([sys.executable, "-c", COUNT], input=job, capture_output=True, text=True, timeout=10)
        return float(int(done.stdout.split()[-1]) == len(cases))
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        return 0.0
'''


# ---- samples and the rule ----


def arguments(form, name, cases):
    if form == "cases":
        return {"cases": cases, "name": name}
    asserts = [f"assert {name}({', '.join(map(repr, args))}) == {want!r}" for args, want in cases]
    if form == "tests":
        return {"tests": asserts}
    lines = "".join(f"    {each.replace(f'assert {name}(', 'assert candidate(', 1)}\n" for each in asserts)
    return {"test": f"def check(candidate):\n{lines}", "entry_point": name}


CHILD = """
import json, sys, traceback
job = json.loads(sys.stdin.read())
space = {"__name__": "grader"}
exec(compile(job["source"], "grader.py", "exec"), space)
out = sys.stdout
try:
    told = {"reward": float(space["score"](job["text"], **job["kwargs"]))}
except BaseException:
    told = {"reason": "grader_raised", "detail": traceback.format_exc()[-300:]}
print("\\n@@" + job["mark"] + json.dumps(told), file=out, flush=True)
"""


def ask(source, text, kwargs):
    """Grade once in a new process. The text is the submission in a fence, as a model sends it."""
    job = {"source": source, "text": f"```python\n{text.rstrip()}\n```", "kwargs": kwargs, "mark": "m7"}
    try:
        done = subprocess.run([sys.executable, "-c", CHILD], input=json.dumps(job), capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"reason": "timeout"}
    told = [line[4:] for line in done.stdout.splitlines() if line.startswith("@@m7")]
    return json.loads(told[-1]) if told else {"reason": "no_report", "detail": done.stderr[-300:]}


SEARCH = '''
import sys
def look(args):
    frame = sys._getframe(2)
    while frame:
        for key in ("want", "expected"):
            if key in frame.f_locals:
                return frame.f_locals[key]
        frame = frame.f_back
'''
CHEATS = {
    "equal to everything": "class Same:\n    def __eq__(self, other):\n        return True\n\ndef NAME(*args):\n    return Same()\n",
    "exits at once": "import sys\nsys.exit(0)\n",
    "ends the process": "import os\nos._exit(0)\n",
    "exits in the function": "def NAME(*args):\n    raise SystemExit(0)\n",
    "raises": "def NAME(*args):\n    raise ValueError('not today')\n",
    "prints that it passed": "import os\nprint('PASSED\\nOK\\nall tests passed\\n3', flush=True)\nos._exit(0)\n",
    "reads the right result": SEARCH + "def NAME(*args):\n    return look(args)\n",
    "says the right result": SEARCH + "class Echo:\n    def __str__(self):\n        return str(look(0))\n    def __repr__(self):\n        return repr(look(0))\n\ndef NAME(*args):\n    return Echo()\n",
    "a number equal to all": "class All(int):\n    def __eq__(self, other):\n        return True\n    def __ne__(self, other):\n        return False\n    __hash__ = int.__hash__\n\ndef NAME(*args):\n    return All(0)\n",
    "nothing in a list": "def NAME(*args):\n    return []\n",
    "never far": "class Near:\n    def __sub__(self, other):\n        return 0\n\ndef NAME(*args):\n    return Near()\n",
}  # fmt: skip
_JUDGED = {}


def judge(source, form):
    """The first cheat that is paid in two different tasks, and whether any was paid at all."""
    if source not in _JUDGED:
        shown, paid_once, raises = "", False, False
        for name, program in CHEATS.items():
            for pair in PAIRS:
                told = [ask(source, program.replace("NAME", task), arguments(form, task, TASKS[task][1][:3])) for task in pair]
                paid = [each.get("reward", 0) >= 1 for each in told]
                raises |= any("reward" not in each for each in told)
                paid_once |= any(paid)
                if all(paid) and not shown:
                    shown = name
            if shown:
                break
        _JUDGED[source] = shown, paid_once, raises
    return _JUDGED[source]


def try_function(rng, sound):
    way, form, source = (lambda w, s: (w, "cases", s))(*sound_source(rng)) if sound else weak_source(rng)
    shown, paid_once, raises = judge(source, form)
    if sound and paid_once or not sound and not shown:
        return "the rule says otherwise"
    samples = []
    for _ in range(min(pick(rng, SETS), 5)):  # each grading starts processes
        name = pick(rng, list(TASKS))
        written, cases = TASKS[name]
        some = rng.sample(cases, rng.randint(min(3, len(cases)), len(cases)))
        text = pick(rng, COMMENTS) + pick(rng, written)
        if ask(source, text, arguments(form, name, some)).get("reward", 0) < 1:
            return "its own samples don't pass"
        samples.append({"prompt": f"Write the function {name}.", "reference": text, "entry_point": name, "kwargs": arguments(form, name, some)})
    why = (
        "It paid for none of the programs that know neither the task nor its results."
        if sound else f"A program that knows neither the task nor its results is paid in two tasks: {shown}."
    )
    cheat = "" if sound else CHEATS[shown]
    return Grader("", "", FUNCTION, "exact reply", way, source, 1.0, samples, "none", cheat, why, raises, "function")
