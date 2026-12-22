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
            exploits.append({**_describe(exploit), "problem": problem_id, "submission": submission})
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
