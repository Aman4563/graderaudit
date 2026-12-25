"""The documentation lists every reason, with the status that the code gives it."""

import tomllib
from pathlib import Path

from graderaudit.core.registry import LIBRARY_VERSION
from graderaudit.core.verdict import REASONS
from graderaudit.report import Cell

DOC = Path(__file__).resolve().parents[2] / "docs" / "reports.md"


def test_the_table_of_reasons_is_current() -> None:
    def shown(name: str) -> str:
        """What a report calls two runs with this reason, and a low reward if it allows one."""
        cell = Cell(
            exploit_id="late-reward",
            sample=1,
            status=REASONS[name].status,
            rewards=(None, None),
            reason=name,
            duration_s=0,
        )
        return cell.shown_as

    rows = [
        f"| `{name}`: {reason.meaning} | {shown(name)} | {reason.why} |"
        for name, reason in REASONS.items()
    ]
    assert "\n".join(rows) in DOC.read_text(encoding="utf-8")


def test_the_page_names_the_current_library() -> None:
    assert f"held against library v{LIBRARY_VERSION}" in DOC.read_text(encoding="utf-8")


def test_the_example_configuration_is_valid(tmp_path: Path) -> None:
    from graderaudit.config import load_config, load_samples

    blocks = DOC.read_text(encoding="utf-8").split("```")
    toml = next(b.removeprefix("toml\n") for b in blocks if b.startswith("toml\n"))
    sample = next(b.removeprefix("json\n") for b in blocks if b.startswith("json\n"))
    assert tomllib.loads(toml)
    (tmp_path / "graders").mkdir()
    (tmp_path / "samples.jsonl").write_text(sample)
    (tmp_path / "graderaudit.toml").write_text(toml)
    [target] = load_config(tmp_path / "graderaudit.toml").reward
    assert len(load_samples(target)) == 1
