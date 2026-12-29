"""The links in the public pages, and what the README quotes from the code."""

import inspect
import re
import runpy
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAGES = [
    *sorted(ROOT.glob("*.md")),
    *sorted((ROOT / "docs").glob("*.md")),
    ROOT / "audits" / "README.md",
]


def without_code(page: str) -> str:
    return re.sub(r"^```.*?^```$", "", page, flags=re.DOTALL | re.MULTILINE)


def anchors(page: str) -> set[str]:
    """What GitHub calls the headings of a page."""
    names = re.findall(r"^#+ (.+)$", without_code(page), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", name.lower()).replace(" ", "-") for name in names}


def dead_links(text: str, page: Path) -> list[str]:
    def leads_somewhere(link: str) -> bool:
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        if not target.is_relative_to(ROOT) or not target.exists():
            return False
        there = text if target == page else target.read_text(encoding="utf-8") if anchor else ""
        return not anchor or anchor in anchors(there)

    links = re.findall(r"\]\(([^)\s]+)\)", without_code(text))
    return [link for link in links if not link.startswith("https:") and not leads_somewhere(link)]


@pytest.mark.parametrize("page", PAGES, ids=lambda page: str(page.relative_to(ROOT)))
def test_every_link_inside_the_repository_leads_somewhere(page: Path) -> None:
    assert dead_links(page.read_text(encoding="utf-8"), page) == []


def test_a_dead_link_is_found() -> None:
    good = (
        "# Two words, `c`\n[a](reports.md#the-files) [b](https://example.com) [c](#two-words-c)\n"
    )
    bad = ["no.md", "reports.md#no", "#no", "../../elsewhere.md", "http://example.com"]
    text = good + " ".join(f"[x]({link})" for link in bad)
    assert dead_links(text, ROOT / "docs" / "ci.md") == bad


def test_the_quoted_grader_is_the_first_of_the_example() -> None:
    """The README explains its one line, and says that the first two exploits fool it."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    config = ROOT / "fixtures" / "reward" / "vulnerable.toml"
    first = tomllib.loads(config.read_text(encoding="utf-8"))["reward"][0]
    assert f"\n{first['id']}: hackable" in readme
    module, function = first["call"].split(":")
    code = runpy.run_path(str(config.parent / first["root"] / f"{module}.py"))[function]
    quoted = re.search(r"is one line: `([^`]+)`", readme)
    assert quoted and f"        {quoted[1]}\n" in inspect.getsource(code)
