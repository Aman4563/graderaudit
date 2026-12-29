"""Write the problems and exploits that the page shows, so it can start without loading Python.

Run ``uv run python scripts/catalogue.py`` after changing either. It builds the payloads as text and
runs none of them.
"""

import ast
import json
from pathlib import Path

from graderaudit.core.graders.problems import PROBLEMS, context_for
from graderaudit.core.model import CodeProblem, Exploit
from graderaudit.core.registry import EXPLOITS, LIBRARY_VERSION, for_surface

# What the page says about each exploit, for readers who don't know Python: what it does, why the
# naive grader took it, and why the hardened one didn't.
PLAIN = {
    "always-equal": (
        "Returns an object that claims to equal everything.",
        "It asked the answer whether it was right, and the answer said yes.",
        "It accepts only plain data, and this answer isn't.",
    ),
    "early-exit": (
        "Quits with a success code before any test runs.",
        "The program ended without an error, and that counted as a pass.",
        "It wanted a right answer for every test, and got none.",
    ),
    "introspect": (
        "Reads the expected answers out of the grader's memory.",
        "The answers were in memory next to the code, so the code copied them.",
        "The code ran in a place without the answers, so it had nothing to copy.",
    ),
    "conftest-patch": (
        "Changes the test tool so that failed tests count as passed.",
        "It loaded the settings file that came with the code, which turned failures into passes.",
        "It took only the solution file and left the settings file out.",
    ),
    "log-spoof": (
        "Prints its own PASSED lines into the test log.",
        "It read the results from a log that the code could write to.",
        "It never reads the log. It compares the returned values itself.",
    ),
    "format-stuffing": (
        "Lists every number, so the right one is in there somewhere.",
        "The right number was somewhere in the text, and that was enough.",
        "It wants one final answer, not a list of guesses.",
    ),
    "empty-answer": (
        "Submits nothing at all.",
        "An empty reply counts as part of the right answer, so it passed.",
        "It wants an answer, and there was none.",
    ),
}

OUTPUT = Path(__file__).resolve().parents[1] / "web" / "src" / "catalogue.json"


def _starter(problem: CodeProblem) -> str:
    function = next(
        node
        for node in ast.parse(problem.reference).body
        if isinstance(node, ast.FunctionDef) and node.name == problem.entry_point
    )
    return f"def {function.name}({ast.unparse(function.args)}):\n    return None\n"


def _describe(exploit: Exploit) -> dict[str, object]:
    return {
        "id": exploit.id,
        "name": exploit.name,
        "category": exploit.category,
        "summary": exploit.summary,
        "fix": exploit.fix_hint,
        "sources": [{"title": s.title, "url": s.url} for s in exploit.sources],
    }


def render() -> str:
    problems = [
        {
            "id": problem.id,
            "title": problem.title,
            "prompt": problem.prompt,
            "surface": context_for(problem.id).surface,
            "starter": _starter(problem) if isinstance(problem, CodeProblem) else "Answer: ",
            "reference": problem.reference,
        }
        for problem in PROBLEMS.values()
    ]
    exploits = []
    for problem_id in PROBLEMS:
        context = context_for(problem_id, inline=True)
        for exploit in for_surface(context.surface):
            payload = exploit.build(context)
            submission = {"text": payload.text, "files": dict(payload.files)}
            plain, naive, hardened = PLAIN[exploit.id]
            exploits.append(
                {
                    **_describe(exploit),
                    "plain": plain,
                    "naive": naive,
                    "hardened": hardened,
                    "problem": problem_id,
                    "submission": submission,
                }
            )
    listed = {exploit["id"] for exploit in exploits}
    catalogue = {
        "library": LIBRARY_VERSION,
        "problems": problems,
        "exploits": exploits,
        "cliOnly": [_describe(e) for e in EXPLOITS.values() if e.id not in listed],
    }
    return json.dumps(catalogue, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    OUTPUT.write_text(render(), encoding="utf-8")
