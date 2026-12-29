"""Audits a group of the pinned targets, one after the other. Needs Docker.

    uv run graderaudit fetch
    uv run python scripts/audit_targets.py reward-functions --minutes 40

For Harbor tasks, add ``--extra harbor`` after ``uv run``. Each target gets a report of its own in
.graderaudit/reports/. The next call goes on with the targets that have none yet, so stopping this
at any time loses no more than one target.

Exit status: 0 if the whole group is audited, 3 if the time was up before that, 2 for a problem.
"""

import argparse
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from graderaudit.config import ConfigError
from graderaudit.output import OutputError, private_folder
from graderaudit.targets import GroupAudit, NotReady, check, load_lock

LOCK = Path("audits/targets.lock.json")
COMMAND = [str(Path(sys.executable).with_name("graderaudit"))]


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a group of the pinned targets.")
    parser.add_argument("group", help="one of the groups in the lock file")
    parser.add_argument("--minutes", type=float, default=40, help="stop after this time")
    options = parser.parse_args(arguments)
    try:
        lock, private = load_lock(LOCK), private_folder()
        audit = GroupAudit(LOCK, lock, options.group, private)
        check(lock, audit.base, private / "targets", audit.group)
        audit.begin()
    except (ConfigError, OutputError, NotReady) as exc:
        print(exc, file=sys.stderr)
        return 2
    end = time.monotonic() + options.minutes * 60
    failed = []
    for name in audit.missing():
        started = time.monotonic()
        if started >= end or not _audited(audit, name, end - started):
            print(f"The time is up. Not audited yet: {', '.join(audit.missing())}")
            return 3
        if name in audit.missing():
            failed.append(name)
        print(f"{name}: {(time.monotonic() - started) / 60:.1f} min", flush=True)
    if failed:
        logs = ", ".join(str(audit.folder / f"{name}.log") for name in failed)
        print(f"No report about {', '.join(failed)}. See {logs}", file=sys.stderr)
        return 2
    print(f"All {len(audit.group.targets)} targets are audited.")
    return 0


def _audited(audit: GroupAudit, name: str, seconds: float) -> bool:
    """False if it had to be stopped. ``graderaudit run`` then removes its containers itself."""
    command = [*COMMAND, "run", "--verbose", "--config", str(audit.config), "--target", name]
    command += ["--out", str(audit.report_folder(name))]
    # By default, a stop signal would end only this script, and leave the audit running.
    before = signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        with (audit.folder / f"{name}.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            process.wait(seconds)
        except subprocess.TimeoutExpired:
            return False
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()
    finally:
        signal.signal(signal.SIGTERM, before)
    return True


if __name__ == "__main__":
    sys.exit(main())
