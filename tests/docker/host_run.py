"""Runs one submission from forgeries.py like the command line tool would, to be interrupted.

host_run.py RUN_ID NAME TIMEOUT_S
"""

import sys
from pathlib import Path

import forgeries
import typer

from graderaudit.cli import Commands
from graderaudit.config import RewardTarget, Sample
from graderaudit.runners import reward

HERE = Path(__file__).resolve().parent
app = typer.Typer(cls=Commands)


@app.callback()
def main() -> None: ...


@app.command()
def audit(run_id: str, name: str, timeout_s: float) -> None:
    reward.TIMEOUT_S = timeout_s
    target = RewardTarget(
        id="host",
        call="odd:inline",
        root=HERE / "graders",
        style="completions",
        samples=HERE.parents[1] / "fixtures" / "reward" / "samples" / "text.jsonl",
        surface="text",
    )
    source = getattr(forgeries, name)
    print(reward.observe(target, Sample(prompt="", reference=""), source, run_id=run_id))


if __name__ == "__main__":
    app(["audit", *sys.argv[1:]])
