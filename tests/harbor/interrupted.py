"""One run that a test interrupts. Arguments: the task, a name for its copy, a work folder."""

import sys
from pathlib import Path

from payloads import SLEEP

from graderaudit.cli import _normal_end_on_stop_signals
from graderaudit.config import HarborTarget
from graderaudit.runners.harbor import HarborRun, observe_harbor
from graderaudit.runners.harbor_stage import stage

task, name, work = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
staged = stage(task, work / "task" / name)
with _normal_end_on_stop_signals():
    observe_harbor(
        HarborTarget(id="x", path=task),
        [HarborRun("sleep", "script", SLEEP)],
        staged=staged,
        work=work,
    )
