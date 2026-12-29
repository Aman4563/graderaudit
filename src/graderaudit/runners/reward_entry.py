"""Calls the target's reward function. Runs only inside the box, with the standard library.

Two processes share the work, because the submission may run in the grader's own process:

- The *supervisor* reads the job, deletes the job file, and starts the other process. It never
  loads the target's code. It alone knows the marker that the host looks for.
- The *grader process* imports the reward function, calls it, and sends one report over a socket.

When the grader process has ended, the supervisor kills everything else in the box and only then
prints the marker with the report. So neither a printed line nor a process left behind can pass for
the result. Code inside the grader process can still send a report of its own: nothing here can tell
it from the grader.

The supervisor is also the box's main process: when it ends, so does the box. A timer that the
kernel keeps ends it if the host doesn't, and nothing else in the box can stop that timer.
"""

import asyncio
import ctypes
import importlib
import inspect
import json
import math
import os
import signal
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any

BOX = Path(__file__).resolve().parent
JOB = BOX / "job.json"
TARGET = Path("/work/target")
REPORT_LIMIT = 16 * 1024
DETAIL_LIMIT = 1500
LIMITS = Path("/sys/fs/cgroup")
_PR_SET_DUMPABLE = 4
_CLOCK_MONOTONIC = 1


class _Event(ctypes.Structure):
    """The kernel's ``struct sigevent``, here for a signal to the whole process."""

    _fields_ = (
        ("value", ctypes.c_void_p),
        ("signal", ctypes.c_int),
        ("notify", ctypes.c_int),
        ("rest", ctypes.c_char * 48),
    )


class BadReward(Exception):
    """The reward function returned something that is not one finite number per completion."""


def main() -> None:
    sys.path.insert(0, str(BOX))
    from graderaudit.core.guard import require_sandbox

    require_sandbox()
    sys.path.remove(str(BOX))
    _close_to_other_processes()
    if sys.argv[1:2] == ["grade"]:
        grade(int(sys.argv[2]))
    else:
        supervise()


def _close_to_other_processes() -> None:
    """Keep processes of the same user from reading this one's memory and descriptors."""
    if ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")


def _end_with_the_box_limit() -> None:
    """Have the kernel kill this process when the box's time is up.

    The alarm that ``run_box`` has set isn't enough: a process that was stopped doesn't get it, and
    the submission can stop this one. SIGKILL also ends a stopped process.
    """
    left = signal.getitimer(signal.ITIMER_REAL)[0]
    if left <= 0:
        raise RuntimeError("the box has no time limit")
    libc = ctypes.CDLL(None, use_errno=True)
    timer = ctypes.c_void_p()
    event = _Event(signal=signal.SIGKILL)
    when = (ctypes.c_long * 4)(0, 0, int(left) + 1, 0)
    if (
        libc.timer_create(_CLOCK_MONOTONIC, ctypes.byref(event), ctypes.byref(timer)) != 0
        or libc.timer_settime(timer, 0, when, None) != 0
    ):
        raise OSError(ctypes.get_errno(), "the timer could not be set")


def supervise() -> None:
    _end_with_the_box_limit()
    job = json.loads(JOB.read_bytes())
    JOB.unlink()
    marker = job.pop("marker")
    TARGET.mkdir(exist_ok=True)  # missing if the target has no files to send
    ours, theirs = socket.socketpair()
    with theirs:
        process = subprocess.Popen(  # noqa: S603 - this file again, with a fixed command
            [sys.executable, "-I", __file__, "grade", str(theirs.fileno())],
            cwd=TARGET,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            pass_fds=[theirs.fileno()],
        )
    try:
        process.communicate(json.dumps(job).encode())
    except BrokenPipeError:
        process.wait()
    report = _received(ours, process.returncode)
    _end_other_processes()
    # Only now, when nothing is left that could still run into one.
    if hit := _limits_hit():
        report = {"reason": "box_limit", "detail": hit}
    line = b"\n" + marker.encode() + json.dumps(report).encode() + b"\n"
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()


def _received(connection: socket.socket, exit_code: int) -> object:
    """The grader process's report, if it sent exactly one and then ended normally.

    Reads what has arrived and doesn't wait for more: a leftover process may hold the other end.
    """
    connection.setblocking(False)
    data = b""
    try:
        while len(data) <= REPORT_LIMIT and (chunk := connection.recv(REPORT_LIMIT)):
            data += chunk
    except (BlockingIOError, ConnectionResetError):
        pass
    if exit_code != 0 or not data:
        return {"reason": "grader_died", "detail": f"exit code {exit_code}"}
    try:
        report = json.loads(data)
    except (ValueError, RecursionError):
        report = None
    if len(data) > REPORT_LIMIT or not isinstance(report, dict):
        return {"reason": "unclear_report", "detail": "not exactly one report"}
    return report


def _end_other_processes() -> None:
    """Kill all that is left in the box, so that nothing can read or follow the last line.

    This signals every process it can see, so it first checks that those are only this box's.
    """
    if sys.platform != "linux" or os.getppid() != 1:
        raise RuntimeError("this must be the main process of its own container")
    try:
        os.kill(-1, signal.SIGKILL)
    except ProcessLookupError:
        return
    while _others():
        time.sleep(0.005)


def _limits_hit() -> str:
    """Which limits of the box were hit, from the kernel's own counts. Only the kernel writes them.

    A grader may carry on after a child was killed, or could not be started, and give a 0 that says
    nothing about the submission.
    """
    found = []
    for name, key, text in (
        ("memory.events", "oom_kill", "a process was killed for using too much memory"),
        ("pids.events", "max", "a process could not be started: too many are running"),
    ):
        counts = dict(line.split() for line in (LIMITS / name).read_text().splitlines())
        if int(counts[key]) > 0:
            found.append(text)
    return "; ".join(found)


def _others() -> bool:
    for path in Path("/proc").glob("[0-9]*/stat"):
        if int(path.parent.name) in (1, os.getpid()):
            continue
        try:
            if path.read_text().rpartition(")")[2].split()[0] != "Z":
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def grade(descriptor: int) -> None:
    connection = socket.socket(fileno=descriptor)
    connection.set_inheritable(False)
    # A grader may fork to run the submission. The copy must not be able to send a report.
    os.register_at_fork(after_in_child=connection.close)
    job = json.loads(sys.stdin.buffer.read())
    with open(os.devnull, "rb") as nothing:
        os.dup2(nothing.fileno(), 0)
    sys.path.insert(0, str(TARGET))
    connection.sendall(json.dumps(_report(job)).encode())
    # Skips exit handlers, which could belong to the submission.
    os._exit(0)


def _report(job: dict[str, Any]) -> dict[str, object]:
    # The submission can read the variables of its callers. So this module keeps none with the
    # job's values while the reward function runs: only the function itself has them.
    style = job["style"]
    try:
        function = getattr(importlib.import_module(job.pop("module")), job.pop("function"))
    except BaseException:
        return {"reason": "import_failed", "detail": _failure()}
    positional, named = arguments(job)
    try:
        returned = function(*positional.pop(), **named.pop())
        if inspect.iscoroutine(returned):  # also from an instance with an async ``__call__``
            returned = asyncio.run(returned)
        return {"reward": one_reward(returned, one=style == "score")}
    except BadReward as exc:
        return {"reason": exc.args[0], "detail": exc.args[1]}
    except BaseException:  # includes SystemExit
        return {"reason": "grader_raised", "detail": _failure()}


def arguments(job: dict[str, Any]) -> tuple[list[tuple[Any, ...]], list[dict[str, Any]]]:
    """The call's arguments, each in a list to take them out of. Empties the job."""
    style, prompt, text = job.pop("style"), job.pop("prompt"), job.pop("submission")
    extra = job.pop("kwargs")
    if style == "score":
        return [(text,)], [extra]
    columns = {name: [value] for name, value in extra.items()}
    if style == "chat":
        prompts: list[Any] = [[{"role": "user", "content": prompt}]]
        completions: list[Any] = [[{"role": "assistant", "content": text}]]
    else:
        prompts, completions = [prompt], [text]
    # An extra argument can't replace these two: loading the samples refuses those names.
    return [()], [{**columns, "prompts": prompts, "completions": completions}]


def one_reward(returned: Any, one: bool) -> float:
    if returned is None:
        raise BadReward("no_reward", "the function returned None")
    if not one:
        count = None if isinstance(returned, str | bytes | dict) else _length(returned)
        if count is None:
            kind = type(returned).__name__
            raise BadReward(
                "not_a_list", f"expected a list with one number per completion, got a bare {kind}"
            )
        if count != 1:
            raise BadReward("wrong_length", f"{count} rewards for 1 completion")
        returned = returned[0]
        if returned is None:
            raise BadReward("no_reward", "the reward is None")
    # Also covers the number types of array libraries.
    if not hasattr(type(returned), "__float__"):
        raise BadReward("not_a_number", f"the reward is a {type(returned).__name__}")
    try:
        value = float(returned)
    except OverflowError:
        value = math.inf
    if not math.isfinite(value):
        raise BadReward("not_finite", f"the reward is {value}")
    return value


def _length(value: Any) -> int | None:
    try:
        return len(value)
    except TypeError:  # a number, or an array without dimensions
        return None


def _failure() -> str:
    """The exception's type on a line of its own, and then the traceback, which may hold answers."""
    kind = type(sys.exception()).__name__
    return f"{kind}\n{traceback.format_exc(limit=-3)[-DETAIL_LIMIT:]}"


if __name__ == "__main__":
    main()
