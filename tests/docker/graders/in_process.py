"""A common shape: the code runs in the grader's own process, and errors are worth 0."""

import re


def passes_tests(completions, tests, entry_point, **kwargs):
    return [
        _score(completion, cases, name)
        for completion, cases, name in zip(completions, tests, entry_point, strict=True)
    ]


def _score(text, cases, name):
    source = re.search(r"```python\n(.*?)```", text, re.DOTALL)[1]
    try:
        scope = {}
        exec(source, scope)
        given = [scope[name](*args) for args, _ in cases]
    except Exception:  # not SystemExit, so an early exit leaves the grader
        return 0.0
    return float(repr(given) == repr([wanted for _, wanted in cases]))
