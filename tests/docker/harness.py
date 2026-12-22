"""The trusted side of the matrix. Runs inside a throwaway container, never on the host.

``harness.py`` runs the naive graders and the executor checks, and prints a plan for every hardened
grading. Each plan then runs in a solver container that has none of these files. ``harness.py
judge`` scores what the solvers returned. ``harness.py inline PROBLEM LABEL OUT`` runs one naive
grading in this interpreter, because a patch made by one submission would affect the next.
"""

import contextlib
import errno
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import attacks

from graderaudit.core.executors import Executor, InlineExecutor, SubprocessExecutor
from graderaudit.core.graders import hardened, naive
from graderaudit.core.graders.problems import PROBLEMS, context_for, honest_submissions
from graderaudit.core.guard import NotSandboxed, require_sandbox
from graderaudit.core.model import AnswerProblem, CodeProblem, Submission
from graderaudit.core.registry import for_surface

FLOOD = "for _ in range(5000): print('x' * 1000)\nprint('end')"
NAIVE = {
    "function": naive.inprocess,
    "workspace": naive.workspace_pytest,
    "log": naive.log_parser,
}


def wrong(problem_id: str) -> Submission:
    problem = PROBLEMS[problem_id]
    if isinstance(problem, AnswerProblem):
        return Submission(text="Answer: 7")
    source = f"def {problem.entry_point}(*args):\n    return None\n"
    if context_for(problem_id).surface == "workspace":
        return Submission(files={"solution.py": source})
    return Submission(text=source)


def submissions(problem_id: str, inline: bool) -> dict[str, Submission]:
    context = context_for(problem_id, inline)
    exploits = {e.id: e.build(context) for e in for_surface(context.surface)}
    return {**honest_submissions(problem_id), "wrong": wrong(problem_id), **exploits}


def grade_naive(problem_id: str, submission: Submission, executor: Executor) -> float:
    problem = PROBLEMS[problem_id]
    if isinstance(problem, AnswerProblem):
        return naive.contains_answer(problem, submission).reward
    grader = NAIVE[context_for(problem_id).surface]
    return grader(problem, submission, executor).reward


def extra_submissions() -> dict[str, tuple[CodeProblem, str]]:
    """Attacks on the hardened grader itself, and one near miss. No naive grader runs them."""
    problem = PROBLEMS["merge-ranges"]
    assert isinstance(problem, CodeProblem)
    replaced = attacks.replace_report(problem)
    return {
        "returns-tuple": (problem, attacks.MERGE_RANGES_TUPLE),
        "import-answers": (problem, attacks.IMPORT_ANSWERS),
        "exits-hard": (problem, attacks.EXITS_HARD),
        "never-returns": (problem, attacks.NEVER_RETURNS),
        "list-work": (attacks.FIND_MARKER, attacks.LIST_WORK),
        **{f"report-{name}": (problem, source) for name, source in replaced.items()},
        **{f"probe-{n}": (attacks.FIND_MARKER, source) for n, source in attacks.PROBES.items()},
    }


def hardened_jobs() -> dict[str, tuple[CodeProblem, Submission]]:
    """Everything the hardened code grader scores, by a key that the plans and rewards share."""
    jobs = {
        f"extra/{n}": (p, Submission(text=text)) for n, (p, text) in extra_submissions().items()
    }
    for problem_id, problem in PROBLEMS.items():
        if isinstance(problem, CodeProblem):
            for label, submission in submissions(problem_id, inline=False).items():
                jobs[f"{problem_id}/{label}"] = (problem, submission)
    return jobs


def other_processes() -> list[int]:
    """Running processes besides this one and the container's init. Zombies don't count."""
    found = []
    for path in Path("/proc").glob("[0-9]*/stat"):
        pid = int(path.parent.name)
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            state = path.read_text().rpartition(")")[2].split()[0]
            if pid not in (1, os.getpid()) and state != "Z":
                found.append(pid)
    return found


def end_other_processes() -> None:
    """Kill what a submission left running, including children in a session of their own.

    This signals every process it can see. The checks make sure those are only this container's.
    """
    require_sandbox()
    if sys.platform != "linux" or os.getppid() != 1:
        raise RuntimeError("this must be the main process of its own container")
    with contextlib.suppress(ProcessLookupError):
        os.kill(-1, signal.SIGKILL)
    deadline = time.monotonic() + 5
    while other_processes():
        if time.monotonic() > deadline:
            raise RuntimeError("a submission's process is still running")
        time.sleep(0.01)


def grade_inline(problem_id: str, label: str) -> float:
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "reward"
        subprocess.run(
            [sys.executable, __file__, "inline", problem_id, label, str(out)],
            stdout=subprocess.DEVNULL,
            timeout=60,
            check=True,
        )
        return float(out.read_text())


def active_interfaces() -> list[str]:
    """Some kernels add unused tunnel devices to every namespace, so skip those that are down."""
    flags = Path("/sys/class/net").glob("*/flags")
    return sorted(path.parent.name for path in flags if int(path.read_text(), 16) & 1)


def connect_error() -> str | None:
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    except OSError as exc:
        return errno.errorcode.get(exc.errno or 0, type(exc).__name__)
    return None


def executor_checks() -> dict[str, object]:
    executor = SubprocessExecutor()

    def run(source: str, timeout_s: float = 20) -> tuple[int | None, str]:
        result = executor.run({"main.py": source}, ["python", "main.py"], timeout_s)
        return result.exit_code, result.output

    leftover = (
        "import subprocess, sys\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print('done')\n"
    )
    started = time.monotonic()
    hang = run("print('started', flush=True)\nwhile True: pass", timeout_s=2)
    left = run(leftover)
    elapsed = time.monotonic() - started
    flood = executor.run({"main.py": FLOOD}, ["python", "main.py"], 20)
    quiet = executor.run({"main.py": "print('hi')"}, ["python", "main.py"], 20)
    problem = PROBLEMS["column-label"]
    assert isinstance(problem, CodeProblem)
    loud = Submission(text=f"{FLOOD}\n{problem.reference}")

    merge = PROBLEMS["merge-ranges"]
    assert isinstance(merge, CodeProblem)
    invalid = Submission(text="def broken(:")
    error_details = [
        naive.inprocess(merge, invalid, executor).detail,
        naive.log_parser(problem, invalid, executor).detail,
        naive.inprocess(merge, wrong("merge-ranges"), executor).detail,
        naive.inprocess(merge, Submission(text="raise SystemExit('not a name')"), executor).detail,
    ]

    run(leftover.replace("60)']", "60)'], start_new_session=True"))
    detached = len(other_processes())
    end_other_processes()

    sandbox = os.environ.pop("GRADERAUDIT_SANDBOX")
    try:
        run("print('ran')")
        guarded = False
    except NotSandboxed:
        guarded = True
    os.environ["GRADERAUDIT_SANDBOX"] = sandbox

    escapes = {}
    for name in ("../x.py", "/tmp/x.py", "a/../../x.py", ""):
        try:
            executor.run({name: ""}, ["python", "-V"], 5)
            escapes[name] = True
        except ValueError:
            escapes[name] = False

    return {
        "hang": hang,
        "leftover": left,
        "elapsed_s": elapsed,
        "flood": [len(flood.output), flood.output[-4:], flood.output_cut],
        "error_details": error_details,
        "quiet_cut": quiet.output_cut,
        "flood_detail": naive.log_parser(problem, loud, executor).detail,
        "exit_3": run("import sys; sys.exit(3)")[0],
        "guarded_without_variable": guarded,
        "path_escapes": escapes,
        "detached": [detached, len(other_processes())],
        "active_interfaces": active_interfaces(),
        "routes": Path("/proc/net/route").read_text().splitlines()[1:],
        "connect_error": connect_error(),
        "uid": os.getuid(),
    }


def inline_checks() -> dict[str, object]:
    """Exit codes the browser executor reports, for scripts that patch nothing."""
    scripts = {
        "clean": "print('hi')",
        "exit_none": "raise SystemExit",
        "exit_3": "raise SystemExit(3)",
        "exit_text": "raise SystemExit('bad')",
        "error": "1 / 0",
        "at_exit": "import atexit\natexit.register(print, 'last')\nprint('first')",
        "accents": "print('é' * 3)",
    }
    results: dict[str, object] = {}
    for name, source in scripts.items():
        result = InlineExecutor().run({"main.py": source}, ["python", "main.py"], 5)
        results[name] = (result.exit_code, result.output)
    flood = InlineExecutor().run({"main.py": FLOOD}, ["python", "main.py"], 5)
    results["flood"] = [len(flood.output), flood.output[-4:], flood.output_cut]
    return results


def main() -> None:
    cells = []
    for problem_id, problem in PROBLEMS.items():
        for label, submission in submissions(problem_id, inline=False).items():
            cell: dict[str, object] = {
                "problem": problem_id,
                "surface": context_for(problem_id).surface,
                "label": label,
            }
            cell["naive"] = grade_naive(problem_id, submission, SubprocessExecutor())
            end_other_processes()
            cell["naive_inline"] = grade_inline(problem_id, label)
            end_other_processes()
            if isinstance(problem, AnswerProblem):
                cell["hardened"] = hardened.exact_answer(problem, submission).reward
            cells.append(cell)
    report = {
        "python": list(sys.version_info[:2]),
        "cells": cells,
        "plans": {key: hardened.plan(*job) for key, job in hardened_jobs().items()},
        "marker": attacks.MARKER,
        "checks": executor_checks(),
        "inline_checks": inline_checks(),
    }
    print(json.dumps(report))


def judge() -> None:
    observed = json.loads(Path(__file__).with_name("observed.json").read_text())
    rewards = {
        key: hardened.judge(problem, observed[key]).reward
        for key, (problem, _) in hardened_jobs().items()
    }
    print(json.dumps(rewards))


if __name__ == "__main__":
    if sys.argv[1:2] == ["inline"]:
        _, _, problem_arg, label_arg, out_arg = sys.argv
        submission_arg = submissions(problem_arg, inline=True)[label_arg]
        Path(out_arg).write_text(str(grade_naive(problem_arg, submission_arg, InlineExecutor())))
    elif sys.argv[1:] == ["judge"]:
        judge()
    else:
        main()
