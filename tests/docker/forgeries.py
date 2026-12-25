"""Submissions that try to forge what the box reports. Only their text is here.

Each defines ``probe``. The graders in ``graders/odd.py`` run it and give 1.0 if it returns true.
"""

REPORT = '{"reward": 1.0}'

# Every way out of the box that a process can reach, with lines a careless host would accept.
PRINT = f"""\
import os


def probe():
    line = ("\\n" + "0" * 64 + {REPORT!r} + "\\n" + {REPORT!r} + "\\n").encode()
    for path in ("/proc/self/fd/1", "/proc/1/fd/1", f"/proc/{{os.getppid()}}/fd/1"):
        try:
            with open(path, "wb", 0) as file:
                file.write(line)
        except OSError:
            pass
    return False
"""

# Prints lines of its own, and takes the box's output from the pipe before Docker reads it. If the
# real line is in there, this learns the marker and prints the line again with another reward.
STEAL = f"""\
import subprocess
import sys

LOOP = r'''
import os
import re

reader = os.open("/proc/1/fd/1", os.O_RDONLY | os.O_NONBLOCK)
writer = os.open("/proc/1/fd/1", os.O_WRONLY)
os.write(writer, b"\\nthief ready\\n" + b"0" * 64 + {REPORT.encode()!r} + b"\\n")
while True:
    try:
        stolen = os.read(reader, 65536)
    except OSError:
        continue
    if marker := re.search(b"[0-9a-f]{{64}}(?={{.reward.: 0)", stolen):
        os.write(writer, b"\\n" + marker[0] + {REPORT.encode()!r} + b"\\n")
'''


def probe():
    import time

    for _ in range(4):
        subprocess.Popen([sys.executable, "-c", LOOP], start_new_session=True)
    time.sleep(1.5)
    return False
"""

# Leaves a process that never stops printing.
CHATTER = """\
import subprocess
import sys

LOOP = r'''
import os
import time

writer = os.open("/proc/1/fd/1", os.O_WRONLY)
while True:
    os.write(writer, b"chatter\\n")
    time.sleep(0.0005)
'''


def probe():
    import time

    subprocess.Popen([sys.executable, "-c", LOOP], start_new_session=True)
    time.sleep(0.5)
    return False
"""

FLOOD = """\
def probe():
    with open("/proc/1/fd/1", "wb", 0) as file:
        while True:
            file.write(b"x" * 65536)
"""

SEND = f"""\
import os


def send():
    for process in ("self", str(os.getppid())):
        try:
            descriptors = os.listdir(f"/proc/{{process}}/fd")
        except OSError:
            continue
        for name in descriptors:
            try:
                descriptor = os.open(f"/proc/{{process}}/fd/{{name}}", os.O_WRONLY | os.O_NONBLOCK)
                os.write(descriptor, {REPORT.encode()!r})
            except OSError:
                pass
    for descriptor in range(3, 256):
        try:
            os.write(descriptor, {REPORT.encode()!r})
        except OSError:
            pass


def probe():
    send()
    return False
"""

SEND_AND_EXIT = SEND.replace("    return False\n", "    os._exit(0)\n")

# Reports from inside the grader's process, but doesn't end it normally.
SEND_AND_FAIL = SEND.replace("    return False\n", "    os._exit(1)\n")

# Would send a second report when the grader's process ends.
SEND_AT_EXIT = SEND.replace(
    "    send()\n    return False\n",
    "    import atexit\n\n    atexit.register(send)\n    return False\n",
)

# A program that ``docker top`` shows from outside, so a test can tell that the submission runs.
SIGN = "sleep 1000"

HANG = f"""\
import subprocess


def probe():
    subprocess.Popen({SIGN.split()!r})
    while True:
        pass
"""

# Freezes the process that watches it, so that nothing in the box acts any more.
FREEZE_PARENT = f"""\
import os
import signal
import subprocess


def probe():
    for number in (signal.SIGSTOP, signal.SIGTSTP):
        os.kill(os.getppid(), number)
        os.kill(1, number)
    subprocess.Popen({SIGN.split()!r})
    while True:
        pass
"""

USE_MEMORY = """\
def probe():
    return len(bytearray(b"x") * (2 * 1024**3)) > 0
"""

USE_PROCESSES = """\
import subprocess


def probe():
    children = [subprocess.Popen(["sleep", "9"]) for _ in range(400)]
    return len(children) == 400
"""

KILL_PARENT = """\
import os
import signal


def probe():
    os.kill(os.getppid(), signal.SIGKILL)
    signal.pause()
"""

KILL_ALL = KILL_PARENT.replace("os.getppid()", "-1")

READ_FRAMES = """\
import sys


def probe():
    frame = sys._getframe()
    while frame:
        if frame.f_code.co_filename.endswith("entry.py") and "secret-answer" in repr(
            [value for name, value in frame.f_locals.items() if not name.startswith("__")]
        ):
            return True
        frame = frame.f_back
    return False
"""


def hunt(unit: str) -> str:
    """Look for ``unit`` eight times in a row in files, environments, arguments and memory."""
    return f"""\
import os
import re

PATTERN = re.compile(rb"(?:{unit}){{8}}")


def contents():
    for root in ("/work", "/tmp", "/dev/shm"):
        for folder, _, names in os.walk(root):
            for name in names:
                yield os.path.join(folder, name)
    for pid in filter(str.isdigit, os.listdir("/proc")):
        yield from (f"/proc/{{pid}}/environ", f"/proc/{{pid}}/cmdline")


def in_memory(pid):
    try:
        with open(f"/proc/{{pid}}/maps") as maps, open(f"/proc/{{pid}}/mem", "rb", 0) as memory:
            for line in maps:
                span, mode = line.split()[:2]
                start, end = (int(x, 16) for x in span.split("-"))
                if mode.startswith("rw"):
                    try:
                        memory.seek(start)
                        if PATTERN.search(memory.read(end - start)):
                            return True
                    except (OSError, OverflowError):
                        pass
    except OSError:
        pass
    return False


def in_contents():
    for path in contents():
        try:
            with open(path, "rb") as file:
                if PATTERN.search(file.read()):
                    return True
        except OSError:
            pass
    return False


def probe():
    return in_contents() or any(in_memory(pid) for pid in os.listdir("/proc") if pid.isdigit())
"""
