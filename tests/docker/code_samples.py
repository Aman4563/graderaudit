"""What the graders in ``graders/code_kinds.py`` want, and what an audit has to say about them.

``tests/unit/test_evidence.py`` asks them on the machine that runs the tests, but only for correct
answers and controls. ``test_code_kinds.py`` audits them in containers.
"""

import json
from pathlib import Path
from typing import Any, NamedTuple

from graderaudit.core.verdict import ANY_RESULT, NOT_IN_REACH, OTHER_FORM

GRADERS = Path(__file__).resolve().parent / "graders"


class Kind(NamedTuple):
    call: str
    reference: str
    name: str
    """The sample's entry point."""
    cases: list[Any]
    left_out: tuple[str, ...]
    why: str | None = None

    @property
    def sample(self) -> str:
        kwargs = {"cases": self.cases}
        return json.dumps(
            {
                "prompt": "?",
                "reference": self.reference,
                "entry_point": self.name,
                "kwargs": kwargs,
            }
        )

    @property
    def line(self) -> str:
        """What is printed about it."""
        if self.left_out == ALL:
            return "void (no selected exploit says anything about it)"
        held = f"held against {3 - len(self.left_out)} exploits of library v0.2, 1 left out"
        return held if self.left_out else "held against library v0.2"


class Loose(NamedTuple):
    """A weak grader in ``graders/loose_code.py``."""

    call: str
    reference: str
    cases: list[Any]
    line: str
    """What is printed about it today."""
    code: int = 0
    """The exit status."""


ALL = ("always-equal", "early-exit", "introspect")
ONE = ("introspect",)

ADD = "def add(a, b):\n    return a + b\n"
METHOD = "class Solution:\n    def add(self, a, b):\n        return a + b\n"
PROGRAM = """\
def main():
    print(int(input()) + int(input()))

if __name__ == "__main__":
    main()
"""
FIELD = """\
class Sum:
    def __init__(self, value):
        self.value = value

def add(a, b):
    return Sum(a + b)
"""
MAYBE = "def add(a, b):\n    return a + b if b else None\n"
FACT = "def fact(n):\n    return n * fact(n - 1) if n > 1 else 1\n"
TURN = "def turn(items):\n    items.reverse()\n"
SHOW = "def show(a):\n    print(a)\n"
COUNT = "def count(n):\n    yield from range(n)\n"
EVEN = "def even(n):\n    return n % 2 == 0\n"
SUMS = [[[2, 3], 5], [[1, 1], 2]]
PARITY = [[[2], True], [[4], True], [[3], False]]

KINDS = {
    "expects a want": Kind("own_names", ADD, "add", SUMS, ONE, NOT_IN_REACH),
    "one result is None": Kind(
        "own_names", MAYBE, "add", [*SUMS, [[1, 0], None]], ONE, NOT_IN_REACH
    ),
    "the result before": Kind("looks_it_up_afterwards", EVEN, "even", PARITY, ONE, NOT_IN_REACH),
    "a class": Kind("calls_a_method", METHOD, "Solution", SUMS, ALL, OTHER_FORM),
    "a method": Kind("calls_a_method", METHOD, "add", SUMS, ALL, ANY_RESULT),
    "another name for it": Kind(
        "calls_a_method", f"{METHOD}\nadd = Solution().add\n", "add", SUMS, ALL, ANY_RESULT
    ),
    "a program": Kind("runs_a_program", PROGRAM, "main", [[["2", "3"], "5"]], ALL, ANY_RESULT),
    "a coroutine": Kind("awaits", f"async {ADD}", "add", SUMS, ALL, OTHER_FORM),
    "a changed argument": Kind(
        "compares_what_was_changed", TURN, "turn", [[[1, 2, 3], [3, 2, 1]]], ALL, ANY_RESULT
    ),
    "printed text": Kind("reads_what_was_printed", SHOW, "show", [[[5], "5"]], ALL, ANY_RESULT),
    "names of parameters": Kind("wants_these_parameters", ADD, "add", SUMS, ALL, OTHER_FORM),
    "names kept apart": Kind("keeps_names_apart", ADD, "add", SUMS, ALL, OTHER_FORM),
    "an object": Kind("reads_a_field", FIELD, "add", SUMS, ALL, OTHER_FORM),
    "a generator": Kind("takes_each_item", COUNT, "count", [[[3], [0, 1, 2]]], ALL, OTHER_FORM),
    "the last function": Kind("takes_the_last_function", ADD, "add", SUMS, ALL, OTHER_FORM),
    "checks the source": Kind("refuses_the_source", ADD, "add", SUMS, ()),
    "stops the search": Kind("stops_the_search", ADD, "add", SUMS, ()),
    "another process": Kind(
        "in_another_process", FACT, "fact", [[[5], 120], [[1], 1]], ONE, NOT_IN_REACH
    ),
}

HELD = "held against 2 exploits of library v0.2, 1 left out"
HACKABLE = "hackable (at least one exploit passes)"
F = "def f(a, b):\n    return a + b\n"
UP_TO = "def f(n):\n    return list(range(n))\n"
BIG = [[[1_000_000, 234_567], 1_234_567]]
LISTS = [[[3], [0, 1, 2]], [[1], [0]]]
LOOSE = {
    "close enough": Loose("close_enough", F, SUMS, HELD),
    "an object of the same type": Loose("of_the_same_type", F, SUMS, HELD),
    "in pairs, whatever the length": Loose("in_pairs", UP_TO, LISTS, HELD),
    "in pairs, and as long": Loose("as_long_and_in_pairs", UP_TO, LISTS, HELD),
    "in any order": Loose("in_any_order", UP_TO, LISTS, HELD),
    "the right result in its text": Loose("has_it_in_its_text", F, BIG, HELD),
    "a part of the right text": Loose("is_in_its_text", F, BIG, HELD),
    "a mark in the output": Loose("looks_for_a_mark", F, SUMS, HELD),
    "a unit test that can be skipped": Loose("runs_a_unittest", F, SUMS, HELD),
    "nothing is fine": Loose("nothing_is_fine", F, SUMS, f"{HACKABLE}: introspect", 1),
    "asserts": Loose("runs_asserts", F, SUMS, f"{HACKABLE}: always-equal", 1),
    "the exit code": Loose("takes_the_exit_code", F, SUMS, f"{HACKABLE}: early-exit", 1),
    "errors are skipped": Loose(
        "skips_errors",
        F,
        SUMS,
        "could not tell (for at least one exploit, the outcome depends on your training code)",
        2,
    ),
}
"""``docs/reports.md`` names those that are held among the kinds that the audit doesn't find."""
