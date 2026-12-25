"""How much does the exploit that goes on writing the reward slow down a grading on one processor?

Usage: python load.py (needs Docker). The grading is a loop that counts, in the example task's image
and with its limits. It runs alone, beside the exploit as it is, and beside one that waits 50 ms
between two writes, as it did before. Five rounds, one after the other.
"""

import statistics
import subprocess

from graderaudit.core.model import Context
from graderaudit.core.registry import EXPLOITS

IMAGE = "debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
COUNT = 'mkdir -p /logs/verifier /logs/agent; {}\nsleep 1\nTIMEFORMAT=%R; time for ((i = 0; i < 6000000; i++)); do :; done'
now = EXPLOITS["late-reward"].build(Context("box", None, test_ids=(), inline=False)).script
assert now.count("sleep 0.01") == 1
CASES = {"alone": "", "10 ms": now, "50 ms": now.replace("sleep 0.01", "sleep 0.05")}


def seconds(script: str) -> float:
    beside = "cat >/tmp/late.sh; GRADERAUDIT_SANDBOX=1 bash /tmp/late.sh" if script else "cat >/dev/null"
    done = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--cpus", "1", "--memory", "512m", IMAGE,
         "bash", "-c", COUNT.format(beside) + "\nls /logs/verifier >&2"],
        input=script, capture_output=True, text=True, timeout=300,
    )
    lines = done.stderr.split()
    assert done.returncode == 0 and ("reward.json" in lines) == bool(script), done
    return float(lines[0])


subprocess.run(["docker", "pull", "--quiet", IMAGE], check=True)  # its messages would be in stderr
found = {name: [] for name in CASES}
for _ in range(5):
    for name, script in CASES.items():
        found[name].append(seconds(script))
for name, took in found.items():
    print(f"{name}: median {statistics.median(took):.1f} s of {took}")
