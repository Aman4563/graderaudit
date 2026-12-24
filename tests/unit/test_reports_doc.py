"""The documentation lists every reason, with the status that the code gives it."""

import tomllib
from pathlib import Path

from graderaudit.core.registry import LIBRARY_VERSION
from graderaudit.core.verdict import REASONS

DOC = Path(__file__).resolve().parents[2] / "docs" / "reports.md"


def test_the_table_of_reasons_is_current() -> None:
    # The shown status mirrors Cell.shown_as: unclear, and the one error that is exploit_incomplete,
    # read as "could not tell"; every other error stays "error".
    def shown(name: str, status: str) -> str:
        return "could not tell" if status == "unclear" or name == "exploit_incomplete" else status

    rows = [
        f"| `{name}`: {reason.meaning} | {shown(name, reason.status)} | {reason.why} |"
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
