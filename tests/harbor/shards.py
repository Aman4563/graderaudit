"""Which harbor test file each CI shard runs. One source of truth for CI and the completeness test.

The shards run side by side so no single job holds every container test. ``test_harbor_shards``
checks that every harbor test file is named by exactly one shard (so none is left out) and that
``ci.yml`` runs exactly these shards (so none is dropped from the matrix).

    python3 tests/harbor/shards.py box   # -> tests/harbor/test_box_exploits.py
"""

SHARDS = {
    "box": ("test_box_exploits.py",),
    "runner": ("test_harbor_runner.py", "test_harbor_client.py", "test_box_held.py"),
    "command": ("test_harbor_command.py", "test_harbor_containers.py"),
    "outcomes": ("test_box_outcomes.py",),
}


def paths(shard: str) -> list[str]:
    return [f"tests/harbor/{name}" for name in SHARDS[shard]]


if __name__ == "__main__":
    import sys

    print(" ".join(paths(sys.argv[1])))
