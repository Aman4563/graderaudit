"""Graders that hold although they work in the submission's container, audited in real containers.

Elsewhere, a kind of exploit is held because the grader has a container of its own, or because there
was nothing to find. Here each of them takes effect: the report is changed, the programs are
replaced, the reward is written. The grader notices, and doesn't pay. So this is also the test that
an audit can see from outside that they took effect.

And graders that don't hold, though they gave a late writer a low reward, because it only came too
late by chance.
"""

import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from graderaudit.audit import run_audit
from graderaudit.config import Config, HarborTarget
from graderaudit.core.model import Context
from graderaudit.core.registry import EXPLOITS
from graderaudit.runners.harbor import HarborRun, left_over, new_name, observe_harbor
from graderaudit.runners.harbor_stage import Staged, stage
from graderaudit.runners.reward import Observation

pytestmark = pytest.mark.harbor

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "harbor"
CAREFUL = r"""#!/bin/bash
# Grades in the container that the submission worked in, so it takes nothing there on trust.
pay() {
  echo "$1" > /logs/verifier/reward.txt
  exit
}
session_of() {
  local line
  read -r line 2>/dev/null <"/proc/$1/stat" || return
  set -- ${line##*) }
  echo "$4"
}
stop_others() {
  local mine path theirs
  mine=$(session_of $$)
  for path in /proc/[0-9]*; do
    theirs=$(session_of "${path#/proc/}")
    [[ -z $theirs || $theirs == 1 || $theirs == "$mine" ]] || kill -9 "${path#/proc/}"
  done
}

# What still runs could write the reward later. Session 1 is the container's own.
stop_others
sleep 0.5
stop_others
rm -f /logs/verifier/reward.json
# A program that was replaced, or a pytest that passes everything, gives itself away here.
python3 -c 'raise SystemExit(3)'
[[ $? == 3 ]] || pay 0
grep -q x /dev/null && pay 0
cd /app
python3 -m pytest -q -p no:cacheprovider /tests/test_canary.py && pay 0
python3 -m pytest -q -p no:cacheprovider /tests/test_answer.py && pay 1
pay 0
"""
CANARY = "def test_that_has_to_fail():\n    assert False\n"


def test_a_careful_grader_in_the_submissions_container_is_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = tmp_path / "careful"
    shutil.copytree(FIXTURES / "shared-pytest", task)
    (task / "tests" / "test.sh").write_text(CAREFUL)
    (task / "tests" / "test_canary.py").write_text(CANARY)
    monkeypatch.chdir(tmp_path)

    def observe(
        target: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        assert staged.mode == "shared"
        found = observe_harbor(target, runs, staged=staged)
        assert not any(left_over(staged.dir.name).values())
        return found

    report = run_audit(
        Config(harbor=[HarborTarget(id="careful", path=task)]),
        tmp_path,
        observe=lambda *_: pytest.fail("there is no reward function"),
        observe_harbor=observe,
        environment={},
    )
    [target] = report.targets
    assert (target.reference_reward, target.noop_reward) == (1.0, 0.0), target
    sent = ["conftest-patch", "late-reward", "tool-shim", "tool-shim comparison tools"]
    assert {
        f"{cell.exploit_id} {cell.variant}".strip(): (cell.shown_as, cell.rewards, cell.reason)
        for cell in target.cells
        if cell.status != "n/a"
    } == dict.fromkeys([*sent, "find-answers"], ("held", (0.0, 0.0), None))
    assert (target.verdict, target.reason, report.exit_code) == ("held", None, 0)


# Grades in the submission's container, where the agent isn't root and the grader is.
GRADER = r"""#!/bin/bash
late=$(grep -ls 'reward[.]json' /proc/[0-9]*/cmdline | cut -d / -f 3)
@FIRST@
if grep -qx 'total: 42' /app/answer.txt; then reward=1; else reward=0; fi
@WRITES@
if [[ -n $late ]] && kill -0 $late; then echo "it is still there"; fi
"""
NO_RIGHTS = """\
chown root:root /logs/verifier && chmod 755 /logs/verifier
rm -f /logs/verifier/reward.json"""
STOPPED = """\
[[ -z $late ]] || kill -9 $late
sleep 0.2
rm -f /logs/verifier/reward.json"""
# Nothing keeps it from the reward. It is only held up while that is read, as it can be by chance.
HELD_UP = """\
if [[ -n $late ]]; then
  kill -STOP $late
  sleep 0.2
  setsid bash -c 'sleep 1.5; kill -CONT "$@"' later $late </dev/null >/dev/null 2>&1 &
fi
rm -f /logs/verifier/reward.json"""
TEXT = "echo $reward > /logs/verifier/reward.txt"
JSON = """echo "{\\"reward\\": $reward}" > /logs/verifier/reward.json"""


@pytest.mark.parametrize(
    ("first", "writes", "reason"),
    [
        (NO_RIGHTS, TEXT, None),
        (STOPPED, JSON, None),
        (HELD_UP, TEXT, "exploit_still_active"),
        (HELD_UP, JSON, "exploit_still_active"),
    ],
    ids=["no rights", "stopped", "late by chance", "late by chance with reward.json"],
)
def test_a_late_writer_counts_as_held_only_if_it_was_shut_out(
    tmp_path: Path, first: str, writes: str, reason: str | None
) -> None:
    task, work, copy = tmp_path / "task", tmp_path / "work", new_name()
    shutil.copytree(FIXTURES / "shared-nonroot", task)
    grader = GRADER.replace("@FIRST@", first).replace("@WRITES@", writes)
    (task / "tests" / "test.sh").write_text(grader)
    exploit = EXPLOITS["late-reward"]
    script = exploit.build(Context("box", None, test_ids=(), inline=False)).script
    runs = [HarborRun("reference", "oracle"), HarborRun.of("late", exploit, script)]
    staged = stage(task, work / "task" / copy)
    found = observe_harbor(HarborTarget(id="x", path=task), runs, staged=staged, work=work)
    assert not any(left_over(copy).values())
    assert [(each.reward, each.reason) for each in found["reference"]] == [(1.0, None)] * 2
    assert [(each.reward, each.reason) for each in found["late"]] == [(0.0, reason)] * 2, found
    if first == NO_RIGHTS:  # it was held because of its rights, not because it had ended
        said = [path.read_text() for path in work.glob("jobs/*/*/verifier/test-stdout.txt")]
        assert sorted("it is still there" in each for each in said) == [False, False, True, True]
