"""The CI harbor shards cover every harbor test, so splitting them leaves none unrun."""

import re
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


def test_ci_runs_exactly_the_named_shards() -> None:
    """The harbor matrix in ci.yml must list the same shards shards.py defines, so adding a shard
    without wiring it into CI (or dropping one) is caught here, not in production."""
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    matrix = re.findall(r"^\s*shard:\s*\[([^\]]+)\]\s*$", ci, re.MULTILINE)
    assert len(matrix) == 1, f"expected one shard matrix in ci.yml, found {len(matrix)}"
    listed = [name.strip() for name in matrix[0].split(",")]
    assert listed == list(SHARDS), (listed, list(SHARDS))
    # The measure step keys off one shard by name; it must still exist.
    measured = re.search(r"matrix\.shard\s*==\s*'([^']+)'", ci)
    assert measured is not None and measured.group(1) in SHARDS
