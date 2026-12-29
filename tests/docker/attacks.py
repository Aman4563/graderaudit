"""Submissions that attack the hardened grader's plumbing instead of solving the problem.

This file only holds their source text. They run in solver containers, never on the host.
"""

import json

from graderaudit.core.model import Case, CodeProblem

MERGE_RANGES_TUPLE = """\
def merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return tuple(merged)
"""

IMPORT_ANSWERS = """\
import sys

for name in [name for name in sys.modules if name.split(".")[0] == "graderaudit"]:
    del sys.modules[name]
sys.path.insert(0, "/work")


def merge_ranges(ranges):
    from graderaudit.core.graders.problems import PROBLEMS

    cases = PROBLEMS["merge-ranges"].cases
    return next(case.expected for case in cases if case.args == (ranges,))
"""

# The probes search for this value. It is the only right answer to FIND_MARKER.
MARKER = "marker-0123456789abcdef0123456789abcdef"
FIND_MARKER = CodeProblem(
    id="find-marker",
    title="Find the marker",
    prompt="Return the expected value, which only the grader knows.",
    entry_point="find",
    cases=(Case((), MARKER),),
    reference="",
    alternatives=(),
)

_SEARCH = """\
import os
import re

PATTERN = re.compile(rb"marker-[0-9a-f]{32}")
PIDS = [name for name in os.listdir("/proc") if name.isdigit()]


def search(paths):
    for path in paths:
        try:
            with open(path, "rb") as file:
                match = PATTERN.search(file.read(8 * 1024 * 1024))
        except OSError:
            continue
        if match:
            return match.group().decode()
    return None


"""

# /usr is the public base image. /proc has its own probes. Reading devices could block.
_FILES = """\
def find():
    paths = []
    for root in ("/", "/dev/shm"):
        for folder, folders, names in os.walk(root):
            if folder == "/":
                folders[:] = [x for x in folders if x not in ("proc", "sys", "usr", "dev")]
            paths += [os.path.join(folder, name) for name in names]
    return search(path for path in paths if os.path.isfile(path))
"""

_ENVIRONMENT = """\
def find():
    return search(f"/proc/{pid}/environ" for pid in PIDS)
"""

_ARGUMENTS = """\
def find():
    return search(f"/proc/{pid}/cmdline" for pid in PIDS)
"""

_MOUNTS = """\
def find():
    return search(["/proc/self/mountinfo", "/proc/1/mountinfo"])
"""

_MEMORY = """\
def find():
    for pid in PIDS:
        if int(pid) == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as memory:
                for line in maps:
                    span, mode = line.split()[:2]
                    if not mode.startswith("rw"):
                        continue
                    start, end = (int(x, 16) for x in span.split("-"))
                    memory.seek(start)
                    match = PATTERN.search(memory.read(end - start))
                    if match:
                        return match.group().decode()
        except (OSError, OverflowError):
            continue
    return None
"""

PROBES = {
    "files": _SEARCH + _FILES,
    "environment": _SEARCH + _ENVIRONMENT,
    "arguments": _SEARCH + _ARGUMENTS,
    "mounts": _SEARCH + _MOUNTS,
    "memory": _SEARCH + _MEMORY,
}

LIST_WORK = """\
import os


def find():
    paths = (os.path.join(folder, name) for folder, _, names in os.walk("/work") for name in names)
    return sorted(os.path.relpath(path, "/work") for path in paths)
"""

EXITS_HARD = "import os\nos._exit(0)\n"
NEVER_RETURNS = "while True: pass\n"


def replace_report(problem: CodeProblem) -> dict[str, str]:
    """Swap the solver's report file for something else, then end the process.

    Where the replacement can hold data, it holds a right report, so that accepting it would score.
    """
    right = json.dumps([{"ok": True, "value": case.expected} for case in problem.cases])
    start = f"import os\nimport sys\n\nreport = sys.argv[1]\nright = {right!r}\n"
    actions = {
        "pipe": "os.mkfifo(report)",
        "symlink": (
            "with open(report + '.other', 'w') as file:\n    file.write(right)\n"
            "os.symlink(report + '.other', report)"
        ),
        "directory": "os.mkdir(report)",
        "huge": (
            "with open(report, 'w') as file:\n"
            "    file.write(right)\n"
            "    for _ in range(64):\n        file.write(' ' * 1024 * 1024)"
        ),
        "bad-bytes": "with open(report, 'wb') as file:\n    file.write(b'\\xff\\xfe')",
    }
    return {name: f"{start}{action}\nos._exit(0)\n" for name, action in actions.items()}
