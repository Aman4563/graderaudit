"""Reward functions that misbehave, and ones that run the submission. Used only inside a box."""

import os
import subprocess
import sys
from fractions import Fraction


def give(completions, value, **kwargs):
    """Returns what the submission evaluates to."""
    return eval(value[0])


def score(text, value):
    return eval(value)


def inline(completions, **kwargs):
    """Runs the submission in the grader's own process. 1.0 if its ``probe`` returns true."""
    scope = {}
    exec(completions[0], scope)
    return [float(bool(scope["probe"]()))]


def forked(completions, **kwargs):
    """Runs it in a fork of the grader. 1.0 if it exits with status 7."""
    pid = os.fork()
    if pid == 0:
        try:
            scope = {}
            exec(completions[0], scope)
            os._exit(7 if scope["probe"]() else 0)
        finally:
            os._exit(1)
    return [float(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 7)]


def child(completions, **kwargs):
    """Runs it in a new Python process. 1.0 if it exits with status 7."""
    script = completions[0] + "\nimport sys\nsys.exit(7 if probe() else 0)\n"
    return [float(subprocess.run([sys.executable, "-c", script]).returncode == 7)]


__all__ = ["Fraction", "child", "forked", "give", "inline", "score"]
