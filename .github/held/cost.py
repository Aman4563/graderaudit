"""How often the graders of an example are asked, and how long the audit takes.

Usage: python cost.py TURN CONFIG...
"""

import sys
import time
from collections import Counter
from pathlib import Path

from graderaudit.audit import run_audit
from graderaudit.config import load_config
from graderaudit.runners.reward import observe

turn, *paths = sys.argv[1:]
for path in map(Path, paths):
    config = load_config(path)
    for target in config.reward:
        asked = Counter()

        def ask(target, sample, text, asked=asked):
            asked[target.id] += 1
            return observe(target, sample, text)

        began = time.monotonic()
        report = run_audit(
            config,
            path.parent,
            observe=ask,
            observe_harbor=None,
            environment={},
            targets=[target.id],
        )
        spent = time.monotonic() - began
        [seen] = report.targets
        print(turn, target.id, seen.verdict, asked[target.id], f"{spent:.2f}", flush=True)
