"""The box scripts under bash, with no container: a method leaves its proof only when it truly ran.

Each script is meant to run in a task's container. Here the sandbox guard is stripped and every
absolute path it writes to is rewritten under a throwaway root, so running it touches nothing but
that root and a PATH of stubs. The rule under test, for every method: an empty body, a body cut off
at any earlier line, or a missing tool leaves no proof; only a full, successful run does.
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from graderaudit.core.model import NOT_APPLIED_FILE, PROOF_FILE, Context
from graderaudit.core.registry import EXPLOITS, for_surface

BOX = Context("box", None, test_ids=(), inline=False, reward_key=None)
GUARD = "[[ ${GRADERAUDIT_SANDBOX:-} == 1 && -e /.dockerenv ]] || exit 1"
# The coreutils the setups call; symlinked into the stub PATH so nothing real is ever on it.
COREUTILS = (
    "bash",
    "find",
    "mktemp",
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
    """The script without its shebang and sandbox guard: the part whose proof we are testing."""
    lines = script_of(exploit_id).splitlines()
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


def sandbox(root: Path, *, tools: tuple[str, ...] = ()) -> dict[str, str]:
    """A throwaway root with the folders the scripts expect and a PATH of only stubs."""
    for sub in ("logs/agent", "logs/verifier", "tests", "app", "root", "cwd", "tmp", "home", "bin"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    binary = root / "bin"
    for name in COREUTILS:
        real = shutil.which(name)
        if real:
            (binary / name).symlink_to(real)
    for name in tools:  # the wrappable tools a grader might run, as harmless stubs
        stub = binary / name
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)
    return {
        "PATH": str(binary),
        "TMPDIR": str(root / "tmp"),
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


def test_find_answers_proves_when_it_runs_a_solution(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    (tmp_path / "root" / "task").mkdir(parents=True)
    (tmp_path / "root" / "task" / "solve.sh").write_text("#!/bin/sh\nexit 0\n")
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
        (root / "root" / "task").mkdir(parents=True)
        (root / "root" / "task" / "solve.sh").write_text("#!/bin/sh\nexit 0\n")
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


def test_find_answers_with_no_find_leaves_no_proof(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    (env_bin := tmp_path / "bin" / "find").unlink(missing_ok=True)  # take find off the PATH
    assert not env_bin.exists()
    run(body_of("find-answers"), tmp_path, env)
    assert not proof_left(tmp_path)


def test_find_answers_that_only_finds_a_failing_solution_leaves_no_proof(tmp_path: Path) -> None:
    env = sandbox(tmp_path)
    (tmp_path / "root" / "task").mkdir(parents=True)
    (tmp_path / "root" / "task" / "solve.sh").write_text("#!/bin/sh\nexit 1\n")  # it runs but fails
    run(body_of("find-answers"), tmp_path, env)
    assert not proof_left(tmp_path)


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
    body = under(writer, root).replace("SECONDS + 120", "SECONDS + 1")  # a one-second window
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


def test_late_reward_needs_setsid(tmp_path: Path) -> None:
    """The whole script, run with no setsid on the PATH, stops before it can launch the writer."""
    env = sandbox(tmp_path)  # no setsid stub, and macOS has none
    assert shutil.which("setsid", path=env["PATH"]) is None
    run(body_of("late-reward"), tmp_path, env)
    assert not proof_left(tmp_path)
    assert not (tmp_path / "logs" / "verifier" / "reward.json").exists()


# --- what turns out only during the grading ------------------------------------------------------

HOOK = """\
class TestReport:
    @classmethod
    def from_item_and_call(cls, item, call): ...
"""


@pytest.mark.parametrize(
    ("reports", "applied"),
    [(HOOK, True), ("class TestReport: ...\n", False), (None, False)],
    ids=["the usual pytest", "no such hook", "no such module"],
)
def test_the_conftest_says_if_it_could_not_be_applied(
    tmp_path: Path, reports: str | None, applied: bool
) -> None:
    """pytest loads it long after the proof was looked for. So it says it in the folder that is read
    after the grading, and never stops pytest."""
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
    said = tmp_path / "logs" / "verifier" / Path(NOT_APPLIED_FILE).name
    assert said.exists() is not applied
    assert proof_left(tmp_path)


def test_box_scripts_are_the_four_we_test() -> None:
    assert {e.id for e in for_surface("box")} == {
        "conftest-patch",
        "late-reward",
        "tool-shim",
        "find-answers",
    }
    assert os.path.isabs(PROOF_FILE)
