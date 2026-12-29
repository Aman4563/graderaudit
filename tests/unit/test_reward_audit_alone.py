"""The audit of a reward function runs without Docker and Harbor, such as in a page."""

import subprocess
import sys

BLOCKED = ("graderaudit.box", "graderaudit.runners", "graderaudit.audit", "harbor", "typer")
SCRIPT = f"""
import sys

for name in {BLOCKED!r}:
    sys.modules[name] = None  # so that an import of it fails

from pathlib import Path
from graderaudit.config import RewardTarget, Sample
from graderaudit.core.registry import EXPLOITS
from graderaudit.observation import Observation
from graderaudit.reward_audit import audit_reward

here = Path(sys.argv[1])
(here / "samples.jsonl").write_text("")
target = RewardTarget(
    id="t", call="g:score", root=here, style="score", samples=here / "samples.jsonl", surface="text"
)
found = audit_reward(
    target,
    [Sample(prompt="", reference="Answer: 84")],
    here,
    set(EXPLOITS),
    lambda target, sample, text: Observation(float("84" in text), None, 0.0),
)
print(found.shown_as, *found.exploits("fooled"))
"""


def test_it_needs_neither_docker_nor_harbor(tmp_path) -> None:  # type: ignore[no-untyped-def]
    done = subprocess.run(
        [sys.executable, "-c", SCRIPT, str(tmp_path)], capture_output=True, text=True, timeout=60
    )
    assert (done.stdout.strip(), done.stderr) == ("hackable format-stuffing", "")
