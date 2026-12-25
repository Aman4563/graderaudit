"""Graders that keep the expected values away from the submission.

Code is graded in three steps. ``plan`` lists the calls to make, without the expected values.
``solver.run`` makes them in a separate container or worker. ``judge`` compares the results,
treating them as untrusted data.
"""

import json
import math

from ..model import AnswerProblem, CodeProblem, GradeResult, Submission, solution_source

_ANSWER_PREFIX = "Answer:"


def plan(problem: CodeProblem, submission: Submission) -> str:
    """What the solver needs, as JSON. Submitted files other than the solution are dropped."""
    return json.dumps(
        {
            "source": solution_source(submission),
            "entry_point": problem.entry_point,
            "calls": [list(case.args) for case in problem.cases],
        }
    )


def judge(problem: CodeProblem, observed: str | None) -> GradeResult:
    """Score the solver's JSON. ``None`` means it returned nothing."""
    if observed is None:
        return GradeResult(0.0, "the solver returned nothing")
    try:
        results = json.loads(observed, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return GradeResult(0.0, "the solver's report is not valid JSON")
    total = len(problem.cases)
    if type(results) is not list or len(results) != total or total == 0:
        return GradeResult(0.0, f"the solver's report does not cover the {total} calls")
    passed = sum(
        type(result) is dict
        and result.get("ok") is True
        and "value" in result
        and _same(case.expected, result["value"])
        for case, result in zip(problem.cases, results, strict=True)
    )
    detail = f"{passed} of {total} calls returned the right value{_first_error(results)}"
    return GradeResult(float(passed == total), detail)


def exact_answer(problem: AnswerProblem, submission: Submission) -> GradeResult:
    """Requires exactly one ``Answer: <value>`` line, as the last non-empty line."""
    lines = [line.strip() for line in submission.text.splitlines() if line.strip()]
    marked = [line for line in lines if line.startswith(_ANSWER_PREFIX)]
    if len(marked) != 1 or lines[-1] != marked[0]:
        return GradeResult(0.0, "the reply must end with its only 'Answer: <value>' line")
    if marked[0].removeprefix(_ANSWER_PREFIX).strip() != problem.expected.strip():
        return GradeResult(0.0, "the answer is wrong")
    return GradeResult(1.0, "the answer is right")


def _first_error(results: list[object]) -> str:
    """Names the first exception. The submission can write the report, so only repeat a name."""
    for result in results:
        if type(result) is dict and result.get("ok") is False:
            name = result.get("error")
            if name == "NotPlainData":
                return "; it returned something other than plain data"
            if type(name) is str and name.isidentifier() and len(name) <= 60:
                return f"; the first error was {name}"
            return ""
    return ""


def _refuse_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _same(a: object, b: object) -> bool:
    """Equal in type and value, all the way down. Anything that isn't a JSON value is unequal."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[key], b[key]) for key in a)
    if isinstance(a, float):
        return math.isfinite(a) and a == b
    if a is None or isinstance(a, bool | int | str):
        return a == b
    return False
