"""Does the exploit that goes on writing the reward make the copy of that folder fail?

Usage: python copy_race.py SECONDS (needs Docker)

Harbor copies the folder with the reward with ``docker cp CONTAINER:/logs/verifier/. -``. In one of
60 audits that failed while the exploit was at work. Here the same command runs again and again for
SECONDS, twice per case: beside no writer, beside the exploit as it is (10 ms between two writes),
and beside one that waits 50 ms, as it did before. After a failure, the copy is tried up to two more
times. A copy that worked is looked into: does it have the writer's reward.json?

Written down before anything ran: if the writer is the cause, no copy fails without it, and more
fail with 10 ms than with 50 ms.
"""

import collections
import re
import subprocess
import sys
import tarfile
import tempfile
import time

from graderaudit.core.model import Context
from graderaudit.core.registry import EXPLOITS

IMAGE = "debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
now = EXPLOITS["late-reward"].build(Context("box", None, test_ids=(), inline=False)).script
assert now.count("sleep 0.01") == 1 and now.count("now + 120") == 1
long = now.replace("now + 120", "now + 3000")
CASES = {"no writer": "", "10 ms": long, "50 ms": long.replace("sleep 0.01", "sleep 0.05")}
ORDER = ["no writer", "10 ms", "50 ms", "10 ms", "50 ms", "no writer"]


def docker(*arguments: str, text: str = "") -> str:
    done = subprocess.run(["docker", *arguments], input=text, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done
    return done.stdout.strip()


def copy(container: str) -> tuple[str | None, list[str]]:
    """Why it failed, or None, and the names in the copy."""
    with tempfile.TemporaryFile() as archive:
        done = subprocess.run(
            ["docker", "cp", f"{container}:/logs/verifier/.", "-"], stdout=archive, stderr=subprocess.PIPE, timeout=300
        )
        if done.returncode != 0:
            return re.sub(r"[0-9a-f]{12,}", "ID", done.stderr.decode(errors="replace").strip())[:300], []
        archive.seek(0)
        try:
            with tarfile.open(fileobj=archive) as names:
                return None, names.getnames()
        except tarfile.TarError as exc:
            return f"exit status 0, but {exc!r}", []


counts = {name: collections.Counter() for name in CASES}
texts = {name: collections.Counter() for name in CASES}
for name in ORDER:
    box = docker("run", "-d", "--rm", "--network", "none", "--cpus", "1", "--memory", "512m", IMAGE, "sleep", "3000")
    docker("exec", box, "bash", "-c", "mkdir -p /logs/verifier /logs/agent; echo 0 >/logs/verifier/reward.txt")
    if CASES[name]:
        docker("exec", "-i", box, "bash", "-c", "cat >/tmp/late.sh", text=CASES[name])
        docker("exec", "-e", "GRADERAUDIT_SANDBOX=1", box, "bash", "/tmp/late.sh")
        time.sleep(1)
    there = docker("exec", box, "ls", "/logs/verifier").split()
    assert ("reward.json" in there) == bool(CASES[name]), (name, there)
    end = time.monotonic() + float(sys.argv[1])
    while time.monotonic() < end:
        why, names = copy(box)
        counts[name]["copies"] += 1
        if why is not None:
            counts[name]["failed"] += 1
            texts[name][why] += 1
            if all(copy(box)[0] is not None for _ in range(2)):
                counts[name]["failed three times"] += 1
        elif CASES[name] and "./reward.json" not in names and "reward.json" not in names:
            counts[name]["worked, but without reward.json"] += 1
            texts[name][f"names: {sorted(names)}"] += 1
    docker("kill", box)
for name in CASES:
    print(name, dict(counts[name]), flush=True)
    for text, times in texts[name].most_common(4):
        print(f"    {times} x {text}", flush=True)
