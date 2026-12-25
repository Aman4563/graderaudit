"""Checks on text that anyone can read in the repository."""

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SUFFIXES = {".md", ".py", ".ts", ".html", ".yml", ".toml", ".json"}
OTHERS_WROTE = {  # a package manager's lists, and a published schema
    "tests/fixtures/sarif-schema-2.1.0.json",
    "web/package-lock.json",
    "web/pyodide.lock.json",
}
BANNED_CLAIM = re.compile(r"unhackable", re.IGNORECASE)
INTERNAL_REFERENCE = re.compile(r"\b(milestone|ruling)\b|\btask \d+\b", re.IGNORECASE)
BRAND = re.compile(
    r"\b(GPT|ChatGPT|Gemini|Claude|OpenAI|Anthropic|Grok|xAI|Llama|Mistral|Qwen|DeepSeek)\b",
    re.IGNORECASE,
)


def public_files() -> list[Path]:
    """Tracked files, plus new ones that aren't ignored, so a mistake shows before the commit."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        timeout=60,
    ).stdout.decode()
    paths = [ROOT / name for name in listed.split("\0") if name]
    return [
        path
        for path in paths
        if path.suffix in SUFFIXES
        and path != Path(__file__).resolve()
        and path.relative_to(ROOT).as_posix() not in OTHERS_WROTE
        and path.is_file()
    ]


def matches(pattern: re.Pattern[str]) -> list[str]:
    return [
        f"{path.relative_to(ROOT)}:{number}: {line.strip()}"
        for path in public_files()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if pattern.search(line)
    ]


def headline(readme: str) -> str:
    """The H1 and the first paragraph after it."""
    blocks = [block for block in re.split(r"\n\s*\n", readme.strip()) if block.strip()]
    assert blocks[0].startswith("# ")
    return "\n".join(blocks[:2])


def test_files_are_found() -> None:
    assert ROOT / "README.md" in public_files()


@pytest.mark.parametrize("name", ["pyproject.toml", "results/summary.json"])
def test_settings_and_data_are_read_too(name: str) -> None:
    assert ROOT / name in public_files()


def test_files_that_others_wrote_are_not_read() -> None:
    assert not OTHERS_WROTE & {path.relative_to(ROOT).as_posix() for path in public_files()}
    assert all((ROOT / name).is_file() for name in OTHERS_WROTE)  # none of them has moved


def test_no_banned_claims() -> None:
    assert matches(BANNED_CLAIM) == []


def test_no_internal_references() -> None:
    assert matches(INTERNAL_REFERENCE) == []


def test_headline_has_no_brand() -> None:
    assert not BRAND.search(headline((ROOT / "README.md").read_text(encoding="utf-8")))


@pytest.mark.parametrize("text", ["Task 3 adds it", "see the ruling", "Milestone two"])
def test_internal_reference_pattern(text: str) -> None:
    assert INTERNAL_REFERENCE.search(text)
