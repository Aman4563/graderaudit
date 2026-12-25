"""Breaks one thing after the other and runs the test that has to notice it.

It is run on a throwaway machine only. Each test has to pass before, and to fail with the fault.
"""

import subprocess
import sys
from pathlib import Path

SRC = Path("src/graderaudit/runners")
RUNNER, HELD = "tests/harbor/test_harbor_runner.py", "tests/harbor/test_box_held.py"
CASES = {
    "a clock that stands still while the machine sleeps": (
        {
            SRC / "harbor_agent.py": (
                '_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)',
                "_CLOCK = time.CLOCK_MONOTONIC",
            )
        },
        ["tests/harbor/test_harbor_client.py", "-k", "sleeps"],
    ),
    "a client that goes on after its audit was killed": (
        {
            SRC / "harbor_agent.py": ("            if not removes:\n", "            if False:\n"),
            SRC / "harbor.py": ("    if alone.is_set():\n", "    if False:\n"),
        },
        [RUNNER, "-k", "slow_client"],
    ),
    "a reward that is not looked at again": (
        {
            SRC / "harbor.py": (
                'if run.waits_s is None or mode == "separate" or unchanged is True:',
                "if True:",
            )
        },
        [HELD, "-k", "shut_out"],
    ),
}


def tested(arguments: list[str]) -> int:
    command = ["uv", "run", "--extra", "harbor", "pytest", "-m", "harbor", "-q", *arguments]
    return subprocess.run(command, check=False).returncode


wrong = []
for name, (changes, arguments) in CASES.items():
    print(f"== {name}: as it is", flush=True)
    if tested(arguments) != 0:
        wrong.append(f"{name}: the test fails without the fault")
    before = {path: path.read_text() for path in changes}
    for path, (old, new) in changes.items():
        assert before[path].count(old) == 1, (path, old)
        path.write_text(before[path].replace(old, new))
    print(f"== {name}: with the fault", flush=True)
    if tested(arguments) != 1:
        wrong.append(f"{name}: not caught")
    for path, text in before.items():
        path.write_text(text)
print("\n".join(wrong) or "each fault was caught")
sys.exit(bool(wrong))
