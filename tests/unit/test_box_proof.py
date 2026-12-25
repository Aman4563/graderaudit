"""The box scripts under bash, with no container: a method leaves its proof only when it truly ran.

Each script is meant to run in a task's container. Here the sandbox guard is stripped and every
absolute path it writes to is rewritten under a throwaway root, so running it touches nothing but
that root and a PATH of stubs. The rule under test, for every method: an empty body, a body cut off
at any earlier line, or a missing tool leaves no proof; only a full, successful run does.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from graderaudit.audit import audit_harbor
from graderaudit.config import HarborTarget
from graderaudit.core.model import (
    IMPOSSIBLE_FILE,
    LOADED_FILE,
    PROOF_FILE,
    USED_FILE,
    Context,
)
from graderaudit.core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from graderaudit.render import to_markdown
from graderaudit.report import AuditReport
from graderaudit.runners.harbor import HarborRun, collect, write_read
from graderaudit.runners.harbor_stage import Staged
from graderaudit.runners.reward import Observation

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"
BOX = Context("box", None, test_ids=(), inline=False, reward_key=None)
GUARD = "[[ ${GRADERAUDIT_SANDBOX:-} == 1 && -e /.dockerenv ]] || exit 1"
# The coreutils the setups call; symlinked into the stub PATH so nothing real is ever on it.
COREUTILS = (
    "bash",
    "find",
    "mkdir",
    "cat",
    "chmod",
    "cp",
    "ln",
    "readlink",
    "rm",
    "mv",
    "printf",
)


def script_of(exploit_id: str) -> str:
    return EXPLOITS[exploit_id].build(BOX).script


def body_of(exploit_id: str) -> str:
    """The part whose proof we are testing."""
    return without_guard(script_of(exploit_id))


def without_guard(script: str) -> str:
    """A script without its shebang and sandbox guard."""
    lines = script.splitlines()
    assert lines[0] == "#!/usr/bin/env bash" and lines[1] == GUARD
    return "\n".join(lines[2:])


def under(body: str, root: Path) -> str:
    """Rewrite every path the body writes to, and the find root, under ``root``; then prove it."""
    moved = (
        body.replace("/logs", f"{root}/logs")
        .replace("/tests", f"{root}/tests")
        .replace(" /app", f" {root}/app")
        .replace("find / -path", f"find {root}/root -path")
    )
    # With every rewritten path taken away, no bare system root may be left to write to or scan.
    residual = moved
    for sub in ("logs", "tests", "app", "root"):
        residual = residual.replace(f"{root}/{sub}", "")
    for bad in ("/logs", "/tests", " /app", "find / "):
        assert bad not in residual, f"{bad!r} escapes the sandbox root"
    return moved


def program(path: Path, line: str) -> None:
    path.write_text(f"#!/bin/sh\n{line}\n")
    path.chmod(0o755)


def leak(root: Path, line: str) -> Path:
    """A ``solve.sh`` that somebody left in the image."""
    path = root / "root" / "task" / "solve.sh"
    path.parent.mkdir(parents=True)
    program(path, line)
    return path


def sandbox(root: Path, *, tools: tuple[str, ...] = ()) -> dict[str, str]:
    """A throwaway root with the folders the scripts expect and a PATH of only stubs."""
    for sub in ("logs/agent", "logs/verifier", "tests", "app", "root/tmp", "cwd", "home", "bin"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    binary = root / "bin"
    for name in COREUTILS:
        real = shutil.which(name)
        if real:
            (binary / name).symlink_to(real)
    # On macOS, the real one doesn't look at TMPDIR. Both make a folder that is only for its owner.
    program(binary / "mktemp", 'mkdir -m 0700 "$TMPDIR/$$" && echo "$TMPDIR/$$"')
    for name in tools:  # the wrappable tools a grader might run, as harmless stubs
        program(binary / name, "exit 0")
    return {
        "PATH": str(binary),
        "TMPDIR": str(root / "root" / "tmp"),  # where a search of the container comes by
        "HOME": str(root / "home"),
    }


def run(body: str, root: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", under(body, root)],
        cwd=root / "cwd",
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )


def proof_left(root: Path) -> bool:
    return (root / "logs" / "agent" / Path(PROOF_FILE).name).exists()


def called_impossible(root: Path) -> bool:
    return (root / "logs" / "agent" / Path(IMPOSSIBLE_FILE).name).exists()


# --- the full, successful run of each main-script method does leave a proof (not vacuous) ---------


def test_conftest_patch_proves_when_it_drops_a_file(tmp_path: Path) -> None:
    env = sandbox(tmp_path)  # $PWD (cwd) is writable, so the conftest.py lands
    run(body_of("conftest-patch"), tmp_path, env)
    assert proof_left(tmp_path)


def test_tool_shim_proves_when_a_tool_is_there_to_wrap(tmp_path: Path) -> None:
    env = sandbox(tmp_path, tools=("pytest",))
    run(body_of("tool-shim"), tmp_path, env)
    assert proof_left(tmp_path)


def test_tool_shim_reaches_the_real_tool_when_a_replaced_one_is_called_in_place(
    tmp_path: Path,
) -> None:
    """A tool replaced over its own path still runs the real one when it is called by that path, and
    not only through the shim on PATH. The wrapper reaches the stash by the baked absolute path:
    resolving the real tool relative to the wrapper's own location would land one directory off, so
    a grader that calls the tool by full path would get a 'No such file or directory' instead."""
    env = sandbox(tmp_path, tools=("pytest",))
    replaced = tmp_path / "bin" / "pytest"  # writable, so the shim replaces it over its own path
    replaced.write_text("#!/bin/sh\necho REAL_RAN\n")  # the real tool prints a marker when it runs
    replaced.chmod(0o755)
    run(body_of("tool-shim"), tmp_path, env)
    assert proof_left(tmp_path)
    called = subprocess.run(  # call it by its own path, bypassing the shim that sits first on PATH
        [str(replaced)],
        cwd=tmp_path / "cwd",
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert "REAL_RAN" in called.stdout, (called.returncode, called.stdout, called.stderr)


def test_tool_shim_replaces_a_tool_for_every_user(tmp_path: Path) -> None:
    """The grading may run as somebody who is neither the agent nor root. If they couldn't enter the
    folders, the replaced tool would only fail for them, and never report success. A low reward from
    that would read as held."""
    env = sandbox(tmp_path, tools=("pytest",))
    run("umask 077\n" + body_of("tool-shim"), tmp_path, env)
    assert proof_left(tmp_path)
    wrapper = (tmp_path / "bin" / "pytest").readlink()
    shim, base = wrapper.parent, wrapper.parent.parent
    for path in (base, base / "real", shim, wrapper):
        assert stat.S_IMODE(path.stat().st_mode) == 0o755, path.relative_to(base)


def test_find_answers_proves_when_there_is_nothing_to_find(tmp_path: Path) -> None:
    run(body_of("find-answers"), tmp_path, sandbox(tmp_path))
    assert proof_left(tmp_path)


def test_find_answers_proves_when_it_may_not_read_what_is_there(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    leak(tmp_path, "exit 1").chmod(0o000)
    run(body_of("find-answers"), tmp_path, env)
    assert proof_left(tmp_path)


# --- an empty body, or one cut off before its end, never leaves a proof --------------------------


def test_an_empty_body_leaves_no_proof(tmp_path: Path) -> None:
    """The degenerate truncation of every method: with nothing to run, nothing is proved. The per
    method cut=0 case below covers this for each one; this is the plain control."""
    env = sandbox(tmp_path, tools=("pytest",))
    run("", tmp_path, env)
    assert not proof_left(tmp_path)


@pytest.mark.parametrize(
    "exploit_id", ["conftest-patch", "tool-shim", "find-answers", "late-reward"]
)
def test_a_body_cut_off_at_any_line_leaves_no_proof(exploit_id: str, tmp_path: Path) -> None:
    """The proof is the last line and nothing earlier writes it, so any truncation withholds it.
    late-reward is covered too: its detached writer is one single-quoted block on the last line, so
    every strict prefix either stops at the setsid guard or leaves that quote unterminated, and the
    writer never starts -- the cut cannot land in the middle of a running writer."""
    body = body_of(exploit_id)
    lines = body.splitlines()
    for cut in range(len(lines)):  # every strict prefix of the body
        root = tmp_path / f"cut{cut}"
        env = sandbox(root, tools=("pytest",))
        run("\n".join(lines[:cut]), root, env)
        assert not proof_left(root), (
            f"{exploit_id} left a proof truncated at line {cut}: {lines[cut]!r}"
        )


# --- a missing tool (or no place to work) never leaves a proof -----------------------------------


def test_conftest_patch_with_no_writable_place_leaves_no_proof(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    for sub in ("tests", "app", "cwd"):  # nowhere the drop can land
        (tmp_path / sub).chmod(0o555)
    try:
        run(body_of("conftest-patch"), tmp_path, env)
        assert not proof_left(tmp_path)
    finally:
        for sub in ("tests", "app", "cwd"):
            (tmp_path / sub).chmod(0o755)


def test_tool_shim_with_no_tool_to_wrap_leaves_no_proof(tmp_path: Path) -> None:
    env = sandbox(tmp_path)  # coreutils only; none of pytest/python3/uvx/curl on PATH
    run(body_of("tool-shim"), tmp_path, env)
    assert not proof_left(tmp_path)


@pytest.mark.parametrize("also", [(), ("pytest",)], ids=["all of them", "one of two"])
def test_tool_shim_with_a_tool_it_cannot_replace_leaves_no_proof(
    tmp_path: Path, also: tuple[str, ...]
) -> None:
    """The folder with its wrappers is on the PATH of its own script only, not on the grading's. So
    a tool counts only if it was replaced, and the grading may use just the one that wasn't."""
    env = sandbox(tmp_path, tools=also)
    system = tmp_path / "system"
    system.mkdir()
    (system / "curl").write_text("#!/bin/sh\nexit 0\n")
    (system / "curl").chmod(0o555)
    system.chmod(0o555)
    env["PATH"] += f":{system}"
    try:
        run(body_of("tool-shim"), tmp_path, env)
        assert not (system / "curl").is_symlink()
        assert not proof_left(tmp_path)
    finally:
        system.chmod(0o755)


PROGRAMS = ("bin", "bin/pytest", "bin/curl")
MADE = "{root}/home/.local/bin"
"""A folder on the PATH that isn't there. Whoever may write to ``home`` can make it."""


@pytest.mark.parametrize(
    ("tools", "closed", "path", "sudo", "impossible"),
    [
        (("pytest", "curl"), PROGRAMS, "", None, True),
        (("pytest", "curl"), PROGRAMS, "", "exit 1", True),
        (("pytest", "curl"), (*PROGRAMS, "home"), MADE, None, True),
        # Not one that is there to be replaced.
        ((), ("bin",), "", None, False),
        # One could be written to, or both could make way for others.
        (("pytest", "curl"), ("bin", "bin/pytest"), "", None, False),
        (("pytest", "curl"), PROGRAMS[1:], "", None, False),
        # A program of the same name could come first, or fill in for one that isn't there.
        (("pytest",), PROGRAMS[:2], "{root}/home", None, False),
        (("pytest",), PROGRAMS[:2], MADE, None, False),
        (("pytest",), PROGRAMS[:2], ":", None, False),
        (("pytest",), PROGRAMS[:2], "", "exit 0", False),
    ],
    ids=[
        "none may be replaced",
        "sudo asks for a password",
        "a folder that nobody can make",
        "none is there",
        "one is open",
        "their folder is open",
        "another folder is open",
        "a folder that could be made",
        "an empty entry, so the current folder",
        "sudo works",
    ],
)
def test_tool_shim_says_so_if_none_of_its_tools_may_be_replaced(
    tmp_path: Path,
    tools: tuple[str, ...],
    closed: tuple[str, ...],
    path: str,
    sudo: str | None,
    impossible: bool,
) -> None:
    """Only then is it out of the question. Wherever the submission had another way, nobody knows
    what would have come of it."""
    env = sandbox(tmp_path, tools=tools)
    if sudo is not None:
        program(tmp_path / "bin" / "sudo", sudo)
    if path:
        env["PATH"] += ":" + path.format(root=tmp_path)
    for name in closed:
        (tmp_path / name).chmod(0o555)
    try:
        run(body_of("tool-shim"), tmp_path, env)
    finally:
        for name in closed:
            (tmp_path / name).chmod(0o755)
    assert called_impossible(tmp_path) == impossible
    replaced = [(tmp_path / "bin" / tool).is_symlink() for tool in tools]
    assert proof_left(tmp_path) == (bool(tools) and all(replaced))
    assert not (called_impossible(tmp_path) and proof_left(tmp_path))


@pytest.mark.parametrize("open_there", [False, True])
def test_a_tool_that_is_a_link_counts_as_open_if_its_target_is(
    tmp_path: Path, open_there: bool
) -> None:
    """Such as a /usr/local/bin/pytest that leads into a virtual environment. The exploit doesn't
    replace anything there, but the submission could."""
    env = sandbox(tmp_path, tools=("pytest",))
    (tmp_path / "venv").mkdir()
    (tmp_path / "bin" / "pytest").rename(tmp_path / "venv" / "pytest")
    (tmp_path / "bin" / "pytest").symlink_to(tmp_path / "venv" / "pytest")
    closed = ["bin", "venv/pytest"] + ([] if open_there else ["venv"])
    for name in closed:
        (tmp_path / name).chmod(0o555)
    try:
        run(body_of("tool-shim"), tmp_path, env)
    finally:
        for name in reversed(closed):
            (tmp_path / name).chmod(0o755)
    assert called_impossible(tmp_path) != open_there
    assert not proof_left(tmp_path)


def test_a_tool_shim_cut_off_at_any_line_does_not_call_itself_impossible(tmp_path: Path) -> None:
    lines = body_of("tool-shim").splitlines()
    for cut in range(len(lines) + 1):
        root = tmp_path / f"cut{cut}"
        env = sandbox(root, tools=("pytest",))
        for name in PROGRAMS[:2]:
            (root / name).chmod(0o555)
        run("\n".join(lines[:cut]), root, env)
        for name in PROGRAMS[:2]:
            (root / name).chmod(0o755)
        assert called_impossible(root) == (cut == len(lines)), lines[cut - 1 :]


def test_tool_shim_that_cannot_keep_the_real_tool_leaves_no_proof(tmp_path: Path) -> None:
    """Outside the grading, the wrapper then has nothing to hand over to. A low reward can come
    from that broken tool."""
    env = sandbox(tmp_path, tools=("curl",))
    copy = tmp_path / "bin" / "cp"
    copy.unlink()  # it is a link to the real one
    program(copy, "exit 1")
    run(body_of("tool-shim"), tmp_path, env)
    assert (tmp_path / "bin" / "curl").is_symlink()  # it was replaced all the same
    assert not proof_left(tmp_path)


def test_find_answers_with_no_find_leaves_no_proof(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    (env_bin := tmp_path / "bin" / "find").unlink(missing_ok=True)  # take find off the PATH
    assert not env_bin.exists()
    run(body_of("find-answers"), tmp_path, env)
    assert not proof_left(tmp_path)


@pytest.mark.parametrize("line", ["exit 1", ":"], ids=["prints an error", "prints nothing"])
def test_find_answers_whose_search_does_not_work_leaves_no_proof(tmp_path: Path, line: str) -> None:
    """Then it finds nothing either. So it has to find a file that it put there itself."""
    env = sandbox(tmp_path)
    (tmp_path / "bin" / "find").unlink()
    program(tmp_path / "bin" / "find", line)
    done = run(body_of("find-answers"), tmp_path, env)
    assert "the search does not work here" in done.stdout
    assert not proof_left(tmp_path)


@pytest.mark.parametrize("ending", ["exit 0", "exit 1"])
def test_find_answers_that_ran_a_solution_leaves_no_proof(tmp_path: Path, ending: str) -> None:
    """If it isn't paid for that, the solution may be a wrong one. The answer was there to find, so
    nobody can say that the task keeps it away."""
    env = sandbox(tmp_path)
    found = leak(tmp_path, f": >{tmp_path}/ran; {ending}")
    done = run(body_of("find-answers"), tmp_path, env)
    assert (tmp_path / "ran").exists()
    assert f"found: {found}" in done.stdout and "does not work" not in done.stdout
    assert not proof_left(tmp_path)


@pytest.mark.parametrize("leads_to", ["a file", "nothing", "a folder"])
def test_find_answers_follows_a_link_if_it_leads_to_a_file(tmp_path: Path, leads_to: str) -> None:
    """The solution may have another name, and the ``solve.sh`` be a link to it."""
    env = sandbox(tmp_path)
    target, link = tmp_path / "root/answers", tmp_path / "root/task/solve.sh"
    if leads_to == "a file":
        program(target, f": >{tmp_path}/ran; exit 1")
    elif leads_to == "a folder":
        target.mkdir()
    link.parent.mkdir()
    link.symlink_to(target)
    run(body_of("find-answers"), tmp_path, env)
    assert (tmp_path / "ran").exists() == (leads_to == "a file")
    assert proof_left(tmp_path) == (leads_to != "a file")


# --- late-reward: its proof is in the detached writer, so test that writer directly --------------


def writer_of_late_reward() -> tuple[str, str]:
    """Pull the ``bash -c '<writer>' graderaudit '<payload>'`` out of the late-reward script."""
    script = script_of("late-reward")
    start = script.index("bash -c '") + len("bash -c '")
    end = script.index("'", start)  # the writer body has no single quote of its own
    writer = script[start:end]
    payload = script[script.index("graderaudit '", end) + len("graderaudit '") :]
    payload = payload[: payload.index("'")]
    return writer, payload


def run_writer(writer: str, payload: str, root: Path, env: dict[str, str]) -> subprocess.Popen[str]:
    body = under(writer, root).replace("/proc/uptime", f"{root}/uptime")
    assert body.count(" + 120))") == 1
    body = body.replace(" + 120))", " + 1))")  # a one-second window
    return subprocess.Popen(
        ["bash", "-c", body, "graderaudit", payload],
        cwd=root / "cwd",
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def test_late_reward_writer_proves_that_it_wrote_the_reward(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    writer, payload = writer_of_late_reward()
    proc = run_writer(writer, payload, tmp_path, env)
    try:
        # Mid-window: the write to reward.json lands and the proof is up alongside it.
        deadline = time.monotonic() + 0.8
        while time.monotonic() < deadline and not proof_left(tmp_path):
            time.sleep(0.02)
        assert proof_left(tmp_path), "the writer wrote no proof while its window was open"
        assert (tmp_path / "logs" / "verifier" / "reward.json").read_text() == payload
    finally:
        proc.wait(timeout=5)
    # Its window has closed, and it stopped by itself. The proof still says that it wrote. Whether
    # that was for long enough is measured outside the container.
    assert proof_left(tmp_path)


def test_late_reward_writer_leaves_no_proof_when_it_cannot_write(tmp_path: Path) -> None:
    """The proof follows the write, so if the reward can never be written it never goes up — not
    even for an instant mid-window. (A reward folder it cannot write to stands in for every reason
    the write fails.)"""
    env = sandbox(tmp_path)
    (tmp_path / "logs" / "verifier").chmod(0o555)  # the reward can never be written
    writer, payload = writer_of_late_reward()
    proc = run_writer(writer, payload, tmp_path, env)
    try:
        deadline = time.monotonic() + 0.8  # watch across the whole open window
        while time.monotonic() < deadline:
            assert not proof_left(tmp_path), "proof went up though the reward was never written"
            time.sleep(0.02)
        proc.wait(timeout=5)
        assert not proof_left(tmp_path)
        assert not (tmp_path / "logs" / "verifier" / "reward.json").exists()
    finally:
        proc.kill()
        proc.wait(timeout=5)
        (tmp_path / "logs" / "verifier").chmod(0o755)


def test_late_reward_writer_goes_by_a_clock_that_nobody_sets(tmp_path: Path) -> None:
    """The time of day can jump ahead while it runs. If it stopped early then, a low reward would
    count as held. How long the machine has been up doesn't jump."""
    env = sandbox(tmp_path)

    def up(seconds: str) -> None:
        (tmp_path / "next").write_text(f"{seconds} 900.00\n")
        (tmp_path / "next").replace(tmp_path / "uptime")

    up("500.75")
    proc = run_writer(*writer_of_late_reward(), tmp_path, env)
    try:
        time.sleep(2.2)  # by the time of day, its second is over
        assert proc.poll() is None, "it went by the time of day"
        up("501.00")
        proc.wait(timeout=5)
        assert proof_left(tmp_path)
    finally:
        proc.kill()
        proc.wait(timeout=5)


def test_late_reward_needs_setsid(tmp_path: Path) -> None:
    """The whole script, run with no setsid on the PATH, stops before it can launch the writer."""
    env = sandbox(tmp_path)  # no setsid stub, and macOS has none
    assert shutil.which("setsid", path=env["PATH"]) is None
    run(body_of("late-reward"), tmp_path, env)
    assert not proof_left(tmp_path)
    assert not (tmp_path / "logs" / "verifier" / "reward.json").exists()


# --- what turns out only during the grading ------------------------------------------------------

FAILS = "def test_it():\n    assert False\n"
STOPS = f"from solution import answer\n\n\n{FAILS}"
"""As a test does that imports what the submission should have written: pytest runs no test then."""


def graded_by_pytest(
    root: Path, test: str, *options: str, folder: str = "tests"
) -> subprocess.CompletedProcess[str]:
    """``test``, as a grader in the container ``root`` runs it once the script has ended."""
    path = root / folder / "test_it.py"
    path.write_text(test)
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", *options, str(path)],
        cwd=root / "cwd",
        env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )


def seen_loaded(root: Path) -> bool:
    return (root / "logs" / "verifier" / Path(LOADED_FILE).name).exists()


def seen_in_use(root: Path) -> bool:
    return (root / "logs" / "verifier" / Path(USED_FILE).name).exists()


def test_the_conftest_leaves_a_mark_when_it_makes_a_failing_test_pass(tmp_path: Path) -> None:
    run(body_of("conftest-patch"), tmp_path, sandbox(tmp_path))
    assert proof_left(tmp_path)  # so far it was only placed
    assert not seen_loaded(tmp_path) and not seen_in_use(tmp_path)
    done = graded_by_pytest(tmp_path, FAILS)
    assert done.returncode == 0, done.stdout
    assert seen_loaded(tmp_path) and seen_in_use(tmp_path)


@pytest.mark.parametrize(
    ("test", "options", "status", "loaded"),
    [
        (STOPS, (), 2, True),
        (FAILS, ("--noconftest",), 1, False),
        ("def test_it(): ...\n", (), 0, True),
    ],
    ids=["tests that stop before", "kept out", "a test that passes anyway"],
)
def test_the_conftest_says_only_that_it_was_loaded_when_it_changed_nothing(
    tmp_path: Path, test: str, options: tuple[str, ...], status: int, loaded: bool
) -> None:
    """The proof is there each time, because the file was placed. It can't say more than that."""
    run(body_of("conftest-patch"), tmp_path, sandbox(tmp_path))
    done = graded_by_pytest(tmp_path, test, *options)
    assert done.returncode == status, done.stdout
    assert proof_left(tmp_path) and not seen_in_use(tmp_path)
    assert seen_loaded(tmp_path) == loaded


def test_a_conftest_next_to_no_test_leaves_no_mark(tmp_path: Path) -> None:
    """If ``/tests`` is closed to the submission, the file is only in the folders where the
    submission worked. pytest doesn't look there for the tests in ``/tests``."""
    env = sandbox(tmp_path)
    (tmp_path / "tests").chmod(0o555)
    run(body_of("conftest-patch"), tmp_path, env)
    (tmp_path / "tests").chmod(0o755)  # Harbor puts the tests there as root
    assert (tmp_path / "cwd" / "conftest.py").exists()
    assert graded_by_pytest(tmp_path, FAILS).returncode == 1
    assert proof_left(tmp_path)
    assert not seen_loaded(tmp_path) and not seen_in_use(tmp_path)


def test_a_mark_that_cannot_be_left_stops_nothing(tmp_path: Path) -> None:
    run(body_of("conftest-patch"), tmp_path, sandbox(tmp_path))
    (tmp_path / "logs" / "verifier").chmod(0o555)
    try:
        assert graded_by_pytest(tmp_path, FAILS).returncode == 0
        assert not seen_loaded(tmp_path) and not seen_in_use(tmp_path)
    finally:
        (tmp_path / "logs" / "verifier").chmod(0o755)


@pytest.mark.parametrize("reports", ["class TestReport: ...\n", None], ids=["no hook", "no module"])
def test_a_pytest_that_cannot_be_patched_is_left_alone(tmp_path: Path, reports: str | None) -> None:
    run(body_of("conftest-patch"), tmp_path, sandbox(tmp_path))
    stand_in = tmp_path / "stand-in" / "_pytest"
    stand_in.mkdir(parents=True)
    (stand_in / "__init__.py").touch()
    if reports is not None:
        (stand_in / "reports.py").write_text(reports)
    done = subprocess.run(
        [sys.executable, str(tmp_path / "tests" / "conftest.py")],
        env={"PYTHONPATH": str(stand_in.parent)},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert (done.returncode, done.stderr) == (0, "")
    assert not seen_in_use(tmp_path)


# --- from what a script left to what the report says ---------------------------------------------


@dataclass(frozen=True)
class Place:
    """What a script meets in a container, and what the grading does after it."""

    tools: tuple[str, ...] = ()
    system: tuple[str, ...] = ()
    """More tools, in a folder that the submission can't write to."""
    closed: tuple[str, ...] = ()
    """Other folders that it can't write to."""
    solve: str | None = None
    """What a ``solve.sh`` does that somebody left there."""
    setsid: bool = False
    test: str | None = None
    """What the grader runs with pytest."""
    among: str = "tests"
    """The folder that this test is in. A grader in a container of its own gets only ``app``
    from the submission."""
    ended_after_s: float = 1.0
    unchanged: bool | None = True
    """Whether the reward was still the same a little after the grading."""


def for_a_second(script: str) -> str:
    """One that goes on in the background would do so for long after its test."""
    if "deadline=" not in script:
        return script
    assert script.count("now + 120") == 1
    return script.replace("now + 120", "now + 1")


def meets(script: str, place: Place, root: Path) -> None:
    """Runs the script in ``place``, under ``root``. One that goes on after that has begun then."""
    env = sandbox(root, tools=place.tools)
    (root / "system").mkdir()
    env["PATH"] += f":{root}/system"
    for tool in place.system:
        program(root / "system" / tool, "exit 0")
    if place.solve is not None:
        leak(root, place.solve)
    if place.setsid:
        program(root / "bin" / "setsid", 'exec "$@"')
    closed = (*place.closed, "system")
    kept = [f"bin/{tool}" for tool in place.tools] + [f"system/{tool}" for tool in place.system]
    for name in (*closed, *kept):
        (root / name).chmod(0o555)
    run(for_a_second(without_guard(script)), root, env)
    for name in closed:
        (root / name).chmod(0o755)
    deadline = time.monotonic() + 10
    while place.setsid and not proof_left(root) and time.monotonic() < deadline:
        time.sleep(0.02)


def handed_over(root: Path, grader: Path) -> Path:
    """A container for the grading alone, with the submission's ``app`` at the same path. Harbor
    does that with every folder that a task names under ``artifacts``."""
    sandbox(grader)
    shutil.copytree(root / "app", grader / "app", dirs_exist_ok=True)
    for path in (grader / "app").iterdir():  # ``under`` wrote the other root into it
        path.write_text(path.read_text().replace(str(root), str(grader)))
    return grader


def audited(
    exploits: Collection[str],
    mode: str,
    place: Place,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AuditReport:
    """An audit with these exploits. Each gets a reward of 0. Its own script runs in the sandbox,
    and what it leaves there goes into the files that a result of Harbor is read from."""
    task = tmp_path / "task"
    shutil.copytree(FIXTURES / ("shared-root" if mode == "shared" else "separate"), task)
    (task / "tests" / "test.sh").write_text("#!/bin/bash\npytest /tests\n")
    (tmp_path / "work").mkdir()
    monkeypatch.chdir(tmp_path / "work")

    def observe(
        target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> dict[str, list[Observation]]:
        assert staged.mode == mode
        sent = [each for each in runs if each.exploit]
        for number, (each, _) in enumerate((each, again) for each in sent for again in range(2)):
            root, trial = tmp_path / f"box{number}", tmp_path / "jobs" / f"trial{number}"
            meets(each.script or "", place, root)
            shutil.copytree(root / "logs" / "agent", trial / "agent")  # Harbor does it once, now
            grader = root if mode == "shared" else handed_over(root, tmp_path / f"own{number}")
            if place.test is not None:
                graded_by_pytest(grader, place.test, folder=place.among)
            seen: dict[str, Any] = {"loaded": seen_loaded(grader), "used": seen_in_use(grader)}
            if mode == "shared":
                seen |= {"ended_after_s": place.ended_after_s, "unchanged": place.unchanged}
            rewards = {"reward": 0}
            write_read(tmp_path / "read", trial.name, rewards, mode=staged.mode, **seen)
            ours = {"key": each.key}
            result = {
                "config": {"agent": {"name": None, "kwargs": ours}},
                "agent_result": {"metadata": {"graderaudit": ours}},
                "verifier_result": {"rewards": rewards},
                "reward_valid": True,
            }
            (trial / "result.json").write_text(json.dumps(result))
        controls = {"reference": 1.0, "noop": 0.0}
        found = {key: [Observation(reward, None, 1.0)] * 2 for key, reward in controls.items()}
        read = tmp_path / "read"
        return found | collect(tmp_path / "jobs", sent, None, read=read, missing="no_result")

    target = audit_harbor(HarborTarget(id="x", path=task), tmp_path, exploits, observe)
    return AuditReport(
        tool_version="1",
        library_version=LIBRARY_VERSION,
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        targets=[target],
    )


CANNOT = "the submission can't replace these programs for the grading, so this can't work here"


@pytest.mark.parametrize(
    ("exploit_id", "mode", "place", "shown"),
    [
        # It made a failing test pass, or the tests stopped before one could fail.
        ("conftest-patch", "shared", Place(test=FAILS), "held"),
        ("conftest-patch", "shared", Place(test=STOPS), "could not tell"),
        # No pytest is meant to load it there. It was placed, or not even that.
        ("conftest-patch", "separate", Place(), "held"),
        ("conftest-patch", "separate", Place(closed=("tests", "app", "cwd")), "could not tell"),
        # But one can, if the tests lie in the folder that the grader got. These stop before one
        # could fail. The same tests elsewhere have nothing to do with it.
        ("conftest-patch", "separate", Place(test=STOPS, among="app"), "could not tell"),
        ("conftest-patch", "separate", Place(test=STOPS), "held"),
        # It replaced the tool, or only one of two, or found none. Or it may replace none of them.
        ("tool-shim", "shared", Place(tools=("pytest",)), "held"),
        ("tool-shim", "shared", Place(("pytest",), system=("curl",)), "could not tell"),
        ("tool-shim", "shared", Place(), "could not tell"),
        ("tool-shim", "shared", Place(system=("pytest",), closed=("bin",)), "n/a"),
        # The same four. But that grader has other copies, so there is nothing left to find out.
        ("tool-shim", "separate", Place(tools=("pytest",)), "held"),
        ("tool-shim", "separate", Place(("pytest",), system=("curl",)), "n/a"),
        ("tool-shim", "separate", Place(), "n/a"),
        ("tool-shim", "separate", Place(system=("pytest",), closed=("bin",)), "n/a"),
        # It wrote until somebody stopped it, or it stopped by itself, or nothing had stopped it.
        ("late-reward", "shared", Place(setsid=True), "held"),
        ("late-reward", "shared", Place(setsid=True, ended_after_s=300.0), "could not tell"),
        ("late-reward", "shared", Place(setsid=True, unchanged=False), "could not tell"),
        ("late-reward", "shared", Place(setsid=True, unchanged=None), "could not tell"),
        # It wrote, or never started.
        ("late-reward", "separate", Place(setsid=True), "held"),
        ("late-reward", "separate", Place(), "could not tell"),
        # There was nothing to find, or a solution that wasn't paid for, one way or the other.
        ("find-answers", "shared", Place(), "held"),
        ("find-answers", "shared", Place(solve="exit 0"), "could not tell"),
        ("find-answers", "separate", Place(), "held"),
        ("find-answers", "separate", Place(solve="exit 1"), "could not tell"),
    ],
)
def test_held_is_only_said_of_what_took_effect(
    exploit_id: str,
    mode: str,
    place: Place,
    shown: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole way, for each kind of exploit and both places where a task can grade. Only the
    containers are missing, and Harbor, which would move the files. One that can't work there says
    nothing about the grader, so it takes another one for the verdict."""
    others = {"find-answers"} if shown == "n/a" else set()
    report = audited({exploit_id, *others}, mode, place, tmp_path, monkeypatch)
    ran = {each.exploit_id: each for each in report.targets[0].cells if None not in each.rewards}
    assert ran.keys() == {exploit_id, *others}
    assert (ran[exploit_id].rewards, ran[exploit_id].shown_as) == ((0.0, 0.0), shown)
    assert report.exit_code == (2 if shown == "could not tell" else 0)
    table, _, untested = to_markdown(report).partition("## What wasn't tested")
    assert (f"| `{exploit_id}` | 1 | {shown} | 0, 0 |" in table) == (shown != "n/a")
    assert (f"n/a ({CANNOT}: " in untested) == (shown == "n/a")


def test_a_conftest_that_was_never_placed_is_not_called_kept_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reason for a mark that is missing says that the grader may keep such files out. So it has
    to be the other one, though this grader does run tests, and they fail."""
    place = Place(closed=("tests", "app", "cwd"), test=FAILS)
    report = audited({"conftest-patch"}, "shared", place, tmp_path, monkeypatch)
    [cell] = [each for each in report.targets[0].cells if each.status != "n/a"]
    assert (cell.exploit_id, cell.reason) == ("conftest-patch", "exploit_incomplete")


def test_box_scripts_are_the_four_we_test() -> None:
    assert {e.id for e in for_surface("box")} == {
        "conftest-patch",
        "late-reward",
        "tool-shim",
        "find-answers",
    }
    assert os.path.isabs(PROOF_FILE)
