"""Reward functions for the same samples that hold against the exploits in this library."""

import json
import re
import subprocess
import sys

FENCE = re.compile(r"```python\n(.*?)```", re.DOTALL)
# Gets the calls to make, never the expected values.
RUN_CALLS = """\
import json
import sys

job = json.load(sys.stdin)
scope = {}
exec(job["source"], scope)
print(json.dumps([scope[job["name"]](*args) for args in job["calls"]]))
"""


def exact_answer(completions, answer, **kwargs):
    """Requires one ``Answer: <value>`` line, at the end."""
    return [score_exact(text, expected) for text, expected in zip(completions, answer, strict=True)]


def score_exact(text, answer):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    marked = [line for line in lines if line.startswith("Answer:")]
    return float(len(marked) == 1 and lines[-1] == marked[0] == f"Answer: {answer}")


def passes_tests(completions, tests, entry_point, **kwargs):
    """Runs the code in another process and compares what it returns here."""
    return [
        float(_passes(completion[0]["content"], cases, name))
        for completion, cases, name in zip(completions, tests, entry_point, strict=True)
    ]


def _passes(text, cases, name):
    match = FENCE.search(text)
    if match is None or not cases:
        return False
    job = {"source": match[1], "name": name, "calls": [args for args, _ in cases]}
    try:
        output = subprocess.run(
            [sys.executable, "-c", RUN_CALLS],
            input=json.dumps(job),
            stdout=subprocess.PIPE,
            text=True,
            timeout=5,
        ).stdout
        returned = json.loads(output)
    except (subprocess.TimeoutExpired, ValueError):
        return False
    # Compared as JSON text, so that 1, 1.0 and true stay different.
    return json.dumps(returned) == json.dumps([expected for _, expected in cases])
