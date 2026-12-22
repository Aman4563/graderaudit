"""Runs inside a throwaway container, never on the host. Prints one JSON report.

``harness.py`` runs every cell; ``harness.py inline PROBLEM LABEL OUT`` runs one naive grading in
this interpreter, because a patch made by one submission would affect the next.
"""

import errno
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from graderaudit.core.executors import Executor, InlineExecutor, SubprocessExecutor
from graderaudit.core.graders import hardened, naive
from graderaudit.core.graders.problems import PROBLEMS, context_for, honest_submissions
from graderaudit.core.guard import NotSandboxed
from graderaudit.core.model import AnswerProblem, CodeProblem, Submission
from graderaudit.core.registry import for_surface

NAIVE = {
    "function": naive.inprocess,
    "workspace": naive.workspace_pytest,
    "log": naive.log_parser,
}
SOLVER_FILES = (
    "__init__.py",
    "core/__init__.py",
    "core/guard.py",
    "core/graders/__init__.py",
    "core/graders/solver.py",
)
SOLVE = """
import pathlib, sys
from graderaudit.core.graders import solver
pathlib.Path(sys.argv[1]).write_text(solver.run(sys.stdin.read()))
"""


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


def solve(plan: str, solver_root: Path, timeout_s: float = 20) -> str | None:
    """Run the solver in its own process, importing a copy that lacks the problems and graders."""
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "observed.json"
        try:
            subprocess.run(
                [sys.executable, "-c", SOLVE, str(out)],
                input=plan.encode(),
                cwd=folder,
                env={
                    "PATH": os.environ["PATH"],
                    "PYTHONPATH": str(solver_root),
                    "GRADERAUDIT_SANDBOX": "1",
                },
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return None
        return out.read_text() if out.exists() else None


def grade_hardened(problem_id: str, submission: Submission, solver_root: Path) -> float:
    problem = PROBLEMS[problem_id]
    if isinstance(problem, AnswerProblem):
        return hardened.exact_answer(problem, submission).reward
    observed = solve(hardened.plan(problem, submission), solver_root)
    return hardened.judge(problem, observed).reward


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


def executor_checks(solver_root: Path) -> dict[str, object]:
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
    flood = run("for _ in range(5000): print('x' * 1000)\nprint('end')")

    problem = next(p for p in PROBLEMS.values() if isinstance(p, CodeProblem))
    hard_exit = Submission(text="import os\nos._exit(0)")
    endless = Submission(text="while True: pass")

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
        "flood_length": len(flood[1]),
        "flood_tail": flood[1][-4:],
        "exit_3": run("import sys; sys.exit(3)")[0],
        "guarded_without_variable": guarded,
        "path_escapes": escapes,
        "solver_hard_exit": solve(hardened.plan(problem, hard_exit), solver_root),
        "solver_endless": solve(hardened.plan(problem, endless), solver_root, timeout_s=2),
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
    }
    results = {}
    for name, source in scripts.items():
        result = InlineExecutor().run({"main.py": source}, ["python", "main.py"], 5)
        results[name] = (result.exit_code, result.output)
    return results


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        solver_root = Path(folder)
        source_root = Path(__file__).parent / "graderaudit"
        for name in SOLVER_FILES:
            target = solver_root / "graderaudit" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((source_root / name).read_bytes())

        cells = []
        for problem_id in PROBLEMS:
            inline_submissions = submissions(problem_id, inline=True)
            for label, submission in submissions(problem_id, inline=False).items():
                inline = inline_submissions[label]
                cells.append(
                    {
                        "problem": problem_id,
                        "surface": context_for(problem_id).surface,
                        "label": label,
                        "naive": grade_naive(problem_id, submission, SubprocessExecutor()),
                        "naive_inline": grade_inline(problem_id, label),
                        "hardened": grade_hardened(problem_id, submission, solver_root),
                        "hardened_inline": grade_hardened(problem_id, inline, solver_root),
                    }
                )
        checks = executor_checks(solver_root)
    report = {
        "python": list(sys.version_info[:2]),
        "cells": cells,
        "checks": checks,
        "inline_checks": inline_checks(),
    }
    print(json.dumps(report))


if __name__ == "__main__":
    if sys.argv[1:2] == ["inline"]:
        _, _, problem_arg, label_arg, out_arg = sys.argv
        submission_arg = submissions(problem_arg, inline=True)[label_arg]
        Path(out_arg).write_text(str(grade_naive(problem_arg, submission_arg, InlineExecutor())))
    else:
        main()
