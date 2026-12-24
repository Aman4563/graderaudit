"""Which harbor test file each CI shard runs. One source of truth for CI and the completeness test.

The three shards run side by side so no single job holds every container test.
``test_harbor_shards`` checks that every harbor test file is named by exactly one shard, so none is
left out of all three.

    python3 tests/harbor/shards.py box   # -> tests/harbor/test_box_exploits.py
"""

SHARDS = {
    "box": ("test_box_exploits.py",),
    "runner": ("test_harbor_runner.py",),
    "command": ("test_harbor_command.py",),
}


def paths(shard: str) -> list[str]:
    return [f"tests/harbor/{name}" for name in SHARDS[shard]]


if __name__ == "__main__":
    import sys

    print(" ".join(paths(sys.argv[1])))
