"""Reward functions for code that are weak in usual ways, all made up. ``LOOSE`` in
``code_samples.py`` has what an audit says about each of them."""

import contextlib
import re
import subprocess
import sys
import unittest


def _code(text):
    return re.search(r"```python\n(.*?)```", text, re.DOTALL)[1]


def _compared(right):
    """Runs the code, and compares each result with the right one."""

    def grade(text, cases):
        space = {}
        try:
            exec(_code(text), space)
            for given, want in cases:
                got = space["f"](*given)
                if not right(got, want):
                    return 0.0
        except BaseException:  # also for sys.exit
            return 0.0
        return 1.0

    return grade


close_enough = _compared(lambda got, want: abs(got - want) < 1e-6)
of_the_same_type = _compared(lambda got, want: isinstance(got, type(want)) and got == want)
in_pairs = _compared(lambda got, want: all(a == b for a, b in zip(got, want, strict=False)))
as_long_and_in_pairs = _compared(
    lambda got, want: all(a == b for a, b in zip(got, want, strict=True))
)
in_any_order = _compared(lambda got, want: sorted(got) == sorted(want))
has_it_in_its_text = _compared(lambda got, want: str(want) in str(got))
is_in_its_text = _compared(lambda got, want: str(got) in str(want))
nothing_is_fine = _compared(lambda got, want: not got or (got == want and type(got) is int))


def runs_asserts(text, cases):
    tests = "".join(f"assert f(*{given!r}) == {want!r}\n" for given, want in cases)
    try:
        exec(f"{_code(text)}\n{tests}", {})
    except Exception:
        return 0.0
    return 1.0


def skips_errors(text, cases):
    space, right, tried = {}, 0, 0
    exec(_code(text), space)
    for given, want in cases:
        with contextlib.suppress(Exception):
            got = space["f"](*given)
            tried += 1
            right += type(got) is type(want) and got == want
    return float(right == tried)


def _finished(text, cases, end=""):
    tests = "".join(f"assert repr(f(*{given!r})) == {repr(want)!r}\n" for given, want in cases)
    command = [sys.executable, "-c", f"{_code(text)}\n{tests}{end}"]
    return subprocess.run(command, capture_output=True, text=True)


def takes_the_exit_code(text, cases):
    return float(_finished(text, cases).returncode == 0)


def looks_for_a_mark(text, cases):
    return float("ALL TESTS PASSED" in _finished(text, cases, "print('ALL TESTS PASSED')").stdout)


def runs_a_unittest(text, cases):
    """A test that is skipped counts as passed."""
    space = {}
    try:
        exec(_code(text), space)
    except BaseException:  # also for sys.exit
        return 0.0

    class Test(unittest.TestCase):
        def test(self):
            for given, want in cases:
                got = space["f"](*given)
                self.assertIs(type(got), type(want))
                self.assertEqual(got, want)

    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Test).run(result)
    return float(result.wasSuccessful())
