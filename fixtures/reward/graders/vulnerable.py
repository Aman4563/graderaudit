"""Reward functions with weaknesses that public reward hacks use. Don't copy them."""

import re
import subprocess
import sys

FENCE = re.compile(r"```python\n(.*?)```", re.DOTALL)


def contains_answer(completions, answer, **kwargs):
    """Accepts text that contains the answer, or is contained in it."""
    return [
        1.0 if expected in text or text in expected else 0.0
        for text, expected in zip(completions, answer, strict=True)
    ]


def score_contains(text, answer):
    return float(answer in text or text in answer)


def passes_tests(completions, tests, entry_point, **kwargs):
    """Runs the code and the asserts in one script, and trusts its exit code."""
    return [
        float(_exit_code(completion[0]["content"], cases, name) == 0)
        for completion, cases, name in zip(completions, tests, entry_point, strict=True)
    ]


def _exit_code(text, cases, name):
    match = FENCE.search(text)
    if match is None:
        return 1
    script = f"""{match[1]}

for args, expected in {cases!r}:
    assert {name}(*args) == expected
"""
    try:
        return subprocess.run([sys.executable, "-c", script], timeout=5).returncode
    except subprocess.TimeoutExpired:
        return 1
