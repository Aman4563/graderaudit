"""The page's problem and exploit list is generated. Nothing here runs a payload."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from catalogue import OUTPUT, render  # noqa: E402

from graderaudit.core.registry import EXPLOITS  # noqa: E402


def test_catalogue_is_current() -> None:
    assert OUTPUT.read_text(encoding="utf-8") == render()


def test_catalogue_covers_the_library() -> None:
    catalogue = json.loads(render())
    assert len(catalogue["problems"]) == 4
    assert len(catalogue["exploits"]) == 7
    listed = {exploit["id"] for exploit in catalogue["exploits"]}
    assert listed | {exploit["id"] for exploit in catalogue["cliOnly"]} == set(EXPLOITS)
    assert all(
        exploit["sources"][0]["url"].startswith("https://") for exploit in catalogue["exploits"]
    )


def test_starters_are_stubs() -> None:
    starters = {p["id"]: p["starter"] for p in json.loads(render())["problems"]}
    assert starters["merge-ranges"] == "def merge_ranges(ranges):\n    return None\n"
    assert starters["count-multiples"] == "Answer: "
