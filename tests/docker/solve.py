"""Entry point of a solver container, which holds one plan and no answers.

``solve.py`` prints the solver's report, or exits with 1 if there is no usable one. ``solve.py OUT``
is the child process that runs the submission and writes the report to ``OUT``.
"""

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

PLAN = Path(__file__).with_name("plan.json")
REPORT_LIMIT = 1024 * 1024
TIMEOUT_S = 10


def read_report(path: Path) -> str | None:
    """The file's text, or None unless it is a regular UTF-8 file within the size limit.

    The submission may have replaced it. Checking the opened file, not the path, leaves no gap
    between the check and the read. ``O_NONBLOCK`` keeps a named pipe from blocking the open.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        with os.fdopen(descriptor, "rb", closefd=False) as file:
            data = file.read(REPORT_LIMIT + 1)
        return data.decode() if len(data) <= REPORT_LIMIT else None
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(descriptor)


def supervise() -> None:
    # Not cleaned up: the container ends with this process.
    folder = Path(tempfile.mkdtemp())
    out = folder / "report.json"
    try:
        subprocess.run(
            [sys.executable, __file__, str(out)],
            cwd=folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        sys.exit(1)
    report = read_report(out)
    if report is None:
        sys.exit(1)
    sys.stdout.write(report)


if __name__ == "__main__":
    if sys.argv[1:]:
        from graderaudit.core.graders import solver

        Path(sys.argv[1]).write_text(solver.run(PLAN.read_text()))
    else:
        supervise()
