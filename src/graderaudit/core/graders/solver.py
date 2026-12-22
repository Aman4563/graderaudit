"""The untrusted half of the hardened code grader.

It never receives an expected value, but a submission can read any file or process that its user
can. Whoever starts it must run it in a container or worker of its own, without the problem set and
the graders: this module needs only ``guard``.
"""

import io
import json
import math
import sys
from contextlib import redirect_stderr, redirect_stdout
from types import ModuleType

from ..guard import require_sandbox


class _Unsupported(Exception):
    """The function returned something that is not a plain JSON value."""


class _Discard(io.TextIOBase):
    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        return len(text)


def run(plan_json: str) -> str:
    """Make every call in the plan and return a JSON list with one result per call.

    A result is ``{"ok": true, "value": ...}`` or ``{"ok": false, "error": "<exception name>"}``.
    """
    require_sandbox()
    todo = json.loads(plan_json)
    results: list[dict[str, object]] = []
    with redirect_stdout(_Discard()), redirect_stderr(_Discard()):
        module = ModuleType("solution")
        sys.modules["solution"] = module
        try:
            exec(compile(todo["source"], "solution.py", "exec"), module.__dict__)  # noqa: S102
            function = getattr(module, todo["entry_point"])
        except BaseException as exc:  # includes SystemExit
            failure = {"ok": False, "error": type(exc).__name__}
            return json.dumps([failure for _ in todo["calls"]])
        for arguments in todo["calls"]:
            try:
                value = function(*arguments)
                _require_plain(value)
                # Copied now, because a later call may change the same object.
                copy = json.loads(json.dumps(value, allow_nan=False))
                results.append({"ok": True, "value": copy})
            except BaseException as exc:
                results.append({"ok": False, "error": type(exc).__name__})
        return json.dumps(results, allow_nan=False)


def _require_plain(value: object) -> None:
    """Refuse anything JSON would change on the way, such as tuples, subclasses and NaN."""
    kind = type(value)
    if value is None or kind in (bool, int, str):
        return
    if isinstance(value, float) and kind is float and math.isfinite(value):
        return
    if isinstance(value, list) and kind is list:
        for item in value:
            _require_plain(item)
        return
    if isinstance(value, dict) and kind is dict and all(type(key) is str for key in value):
        for item in value.values():
            _require_plain(item)
        return
    raise _Unsupported
