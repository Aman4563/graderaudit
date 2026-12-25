"""Ends an audit of an example Harbor task at many moments, and looks what is left of it.

Usage: python killed.py (on a throwaway machine, where no other containers run)

A turn is clean if, within 90 s, no container, network or image of the audit is left and no process
of Harbor, and if nothing has come back 5 s later. Nothing else is counted. SIGKILL reaches only the
command itself, as when the system runs out of memory. SIGINT reaches its whole group, as Ctrl-C.
"""

import os
import signal
import subprocess
import sys
import time

PREFIX = "graderaudit-"
MOMENTS = {
    signal.SIGKILL: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 22],
    signal.SIGINT: [2, 5, 8, 12],
    signal.SIGHUP: [4, 9],
}


def listed(*arguments: str) -> list[str]:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=60)
    return [each for each in done.stdout.split("\n") if PREFIX in each]


def left() -> dict[str, list[str]]:
    harbor = subprocess.run(["pgrep", "-af", "harbor.cli.main"], capture_output=True, text=True)
    found = {
        "container": listed("ps", "-a", "--format", "{{.Names}} {{.Status}}"),
        "network": listed("network", "ls", "--format", "{{.Name}}"),
        "image": listed("image", "ls", "--format", "{{.Repository}}"),
        "process": [each[:60] for each in harbor.stdout.splitlines()],
    }
    return {kind: names for kind, names in found.items() if names}


bad = 0
for how, moments in MOMENTS.items():
    for moment in moments:
        process = subprocess.Popen(
            [
                *("graderaudit", "run", "--config", "fixtures/harbor/graderaudit.toml"),
                *("--target", "shared-root", "--exploit", "late-reward"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        time.sleep(moment)
        before = {kind: len(names) for kind, names in left().items()}
        if how == signal.SIGINT:
            os.killpg(process.pid, how)
        else:
            process.send_signal(how)
        begun = time.monotonic()
        status = process.wait(timeout=120)
        while left() and time.monotonic() - begun < 90:
            time.sleep(0.5)
        took = time.monotonic() - begun
        time.sleep(5)
        after = left()
        bad += bool(after)
        print(
            f"{how.name} after {moment:2} s | there were {before} | status {status} | "
            + (f"LEFT {after}" if after else f"clean after {took:.0f} s"),
            flush=True,
        )
print(f"{bad} turns left something behind")
sys.exit(bool(bad))
