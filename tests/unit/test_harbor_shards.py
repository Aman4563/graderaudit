"""The CI harbor shards cover every harbor test, so splitting them leaves none unrun."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "harbor"))

from shards import SHARDS  # noqa: E402

# Built from parts so this file does not itself count as a harbor test when it scans for them.
_MARKER = "mark." + "harbor"


def test_every_harbor_test_file_is_in_exactly_one_shard() -> None:
    marked = {
        path
        for path in (ROOT / "tests").rglob("test_*.py")
        if _MARKER in path.read_text(encoding="utf-8")
    }
    named = [ROOT / "tests" / "harbor" / name for names in SHARDS.values() for name in names]
    assert set(named) == marked, "a harbor test file is missing from the shards, or named twice"
    assert len(named) == len(set(named)), "the shards overlap"
