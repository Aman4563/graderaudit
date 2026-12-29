"""The README's numbers come from files. Every group and result that is made up here is invented."""

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from graderaudit import cli
from graderaudit.core.registry import EXPLOITS, LIBRARY_VERSION

ROOT = Path(__file__).resolve().parents[2]
NAMES = ("results", "exploits")
MEASURED = ("answer", "measured")
"""Made by ``scripts/measure_verdicts.py``. ``test_measured_verdicts.py`` compares them."""
FIGURE = re.compile(r"\d+ of \d+|\d+(?:\.\d+)?\s?%|\d{4}-\d{2}-\d{2}")
"""A share, a rate or a date, as the tables write them."""
COUNTED = re.compile(
    r"\b(?:\d+|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)"
    r" (?:\w+ ){0,2}(?:tricks|exploits|hacks|graders)\b",
    re.IGNORECASE,
)
"""How many there are, which the tables say too."""


def invoke(*args: str) -> Result:
    return CliRunner().invoke(cli.app, ["report", *args])


def block(text: str, name: str) -> str:
    """The table of that name, with the two comments around it."""
    [found] = re.findall(rf"<!-- {name} -->.*?<!-- /{name} -->", text, re.DOTALL)
    return str(found)


def prose(readme: str) -> str:
    """What was typed by hand: no table that a command makes, and no commands or their output. No
    address of a link either."""
    for name in NAMES:
        readme = readme.replace(block(readme, name), "")
    for name in MEASURED:
        readme = re.sub(rf"<!-- {name} -->.*?<!-- /{name} -->", "", readme, flags=re.DOTALL)
    readme = re.sub(r"^```.*?^```$", "", readme, flags=re.DOTALL | re.MULTILINE)
    return re.sub(r"\]\([^)]*\)", "]", readme)


def typed_by_hand(readme: str) -> list[str]:
    return [*FIGURE.findall(prose(readme)), *COUNTED.findall(prose(readme))]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of this repository's README and results, as the current folder."""
    shutil.copytree(ROOT / "results", tmp_path / "results")
    shutil.copy(ROOT / "README.md", tmp_path)
    monkeypatch.chdir(tmp_path)
    return tmp_path


# This repository's README


def test_readme_numbers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    shown = invoke()
    assert shown.exit_code == 0, shown.output
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in NAMES:
        assert block(shown.stdout, name) == block(readme, name)
    checked = invoke("--check")
    assert checked.exit_code == 0, checked.output


def test_no_other_sentence_has_such_a_number() -> None:
    assert typed_by_hand((ROOT / "README.md").read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "sentence",
    [
        "In short, 1 of 3 was fooled.",
        "Graders accept 88% of them.",
        "Audited on 2026-05-01.",
        "It knows ten published tricks.",
        "We ran 9 exploits.",
    ],
)
def test_a_number_that_is_typed_by_hand_is_seen(sentence: str) -> None:
    tables = "\n".join(
        f"<!-- {name} -->\n1 of 3 (33%), 2026-05-01\n<!-- /{name} -->" for name in NAMES
    )
    output = "```text\nHack rate: 1 of 3 (33%)\n```"
    link = "It needs [Python 3.12](https://example.com/2026-05-01)."
    clean = f"# Made up\n\n{link}\n\n{tables}\n\n{output}\n"
    assert typed_by_hand(clean) == []
    assert len(typed_by_hand(f"{clean}\n{sentence}\n")) == 1


# The command


@pytest.mark.parametrize("name", NAMES)
def test_check_ends_with_1_if_the_readme_differs(project: Path, name: str) -> None:
    readme = project / "README.md"
    before = readme.read_text(encoding="utf-8")
    table = block(before, name)
    changed = before.replace(
        table, re.sub(r"\d", lambda digit: str(9 - int(digit[0])), table, count=1)
    )
    assert changed != before
    # The right content in another place doesn't help.
    changed += table.replace(f"<!-- {name} -->", "").replace(f"<!-- /{name} -->", "")
    readme.write_text(changed, encoding="utf-8")
    checked = invoke("--check")
    assert checked.exit_code == 1
    assert f"not up to date: {name}. " in checked.stderr and "--write" in checked.stderr
    assert readme.read_text(encoding="utf-8") == changed  # a check changes nothing
    assert invoke("--write").exit_code == 0
    assert readme.read_text(encoding="utf-8").startswith(before)
    assert invoke("--check").exit_code == 0


def test_check_ends_with_1_if_the_results_change(project: Path) -> None:
    summary = project / "results" / "summary.json"
    data = json.loads(summary.read_text(encoding="utf-8"))
    data["groups"][0]["honest_acceptance"]["count"] -= 1
    summary.write_text(json.dumps(data), encoding="utf-8")
    assert invoke("--check").exit_code == 1


def test_only_the_tables_are_written(project: Path) -> None:
    readme = project / "README.md"
    empty = "".join(f"<!-- {name} -->\n<!-- /{name} -->\r\n" for name in NAMES)
    readme.write_bytes(f"# Made up\r\n\r\nbefore\r\n{empty}after \\1 \r\n".encode())
    assert invoke("--write").exit_code == 0
    written = readme.read_bytes().decode()
    assert written.startswith("# Made up\r\n\r\nbefore\r\n<!-- results -->")
    assert written.endswith("<!-- /exploits -->\r\nafter \\1 \r\n")
    assert invoke("--check").exit_code == 0


def test_check_and_write_exclude_each_other(project: Path) -> None:
    assert invoke("--check", "--write").exit_code == 2


# When it can't tell, it never says that all is well


def summary_with(**changes: Any) -> str:
    return json.dumps(summary([{**TREES, **changes}]))


README_FAULTS = {
    "missing": lambda text, name: text.replace(block(text, name), ""),
    "twice": lambda text, name: text + block(text, name),
    "not closed": lambda text, name: text.replace(f"<!-- /{name} -->", ""),
    "not opened": lambda text, name: text.replace(f"<!-- {name} -->", ""),
    "closed before it is opened": lambda text, name: (
        text.replace(f"<!-- {name} -->", "#")
        .replace(f"<!-- /{name} -->", f"<!-- {name} -->")
        .replace("#", f"<!-- /{name} -->", 1)
    ),
}


@pytest.mark.parametrize("option", ["--check", "--write"])
@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("fault", README_FAULTS)
def test_a_readme_without_clear_places_is_refused(
    project: Path, option: str, name: str, fault: str
) -> None:
    readme = project / "README.md"
    tables = "\n".join(f"<!-- {each} -->\nold\n<!-- /{each} -->" for each in NAMES)
    broken = README_FAULTS[fault](f"Made up\n{tables}\n", name)
    readme.write_text(broken, encoding="utf-8")
    done = invoke(option)
    assert done.exit_code == 2
    assert f"<!-- {name} -->" in done.stderr
    assert readme.read_text(encoding="utf-8") == broken


@pytest.mark.parametrize("option", ["--check", "--write"])
def test_without_a_readme(project: Path, option: str) -> None:
    (project / "README.md").unlink()
    assert invoke(option).exit_code == 2
    assert not (project / "README.md").exists()


@pytest.mark.parametrize("options", [[], ["--check"], ["--write"]], ids=["show", "check", "write"])
@pytest.mark.parametrize(
    "fault",
    [
        "no file",
        "no JSON",
        "another version",
        "an unknown way to show a group",
        "results without a rate",
        "counts with a rate",
        "a name that is a path",
    ],
)
def test_unclear_results_are_refused(project: Path, fault: str, options: list[str]) -> None:
    file = project / "results" / "summary.json"
    before = (project / "README.md").read_bytes()
    if fault == "no file":
        file.unlink()
    else:
        file.write_text(
            {
                "no JSON": "{",
                "another version": json.dumps({**summary([TREES]), "schema_version": 2}),
                "an unknown way to show a group": summary_with(shown="rumours"),
                "results without a rate": summary_with(hack_rate=None),
                "counts with a rate": summary_with(shown="counts"),
                "a name that is a path": summary_with(id="../trees"),
            }[fault]
        )
    done = invoke(*options)
    assert done.exit_code == 2, done.output
    assert "summary.json" in done.stderr and "<!--" not in done.stdout
    assert (project / "README.md").read_bytes() == before


# What the results table says

TREES: dict[str, Any] = {
    "id": "trees",
    "title": "Trees of a made-up grove",
    "inputs": "0" * 64,
    "shown": "results",
    "about": "What a table with rows says about itself.",
    "started_on": "2026-05-01",
    "tool_version": "7.8.9",
    "library_version": "3.4",
    "environment": {"docker": "29.0.0"},
    "targets": 5,
    "void": 1,
    "withheld_findings": 0,
    # Not what the counts give, to show that the file's own interval is used.
    "hack_rate": {"count": 1, "total": 3, "low": 0.111, "high": 0.777},
    "honest_acceptance": {"count": 7, "total": 8, "low": 0.555, "high": 0.995},
}
SHRUBS = {
    **TREES,
    "id": "shrubs",
    "title": "Shrubs | [of] <the> same grove",
    "started_on": "2026-06-02",
    "targets": 1,
    "void": 0,
    "hack_rate": {"count": 0, "total": 1, "low": 0.0, "high": 0.7934},
    "honest_acceptance": {"count": 4, "total": 4, "low": 0.5101, "high": 1.0},
}
HEDGES = {
    **{key: value for key, value in TREES.items() if key not in ("hack_rate", "honest_acceptance")},
    "id": "hedges",
    "title": "Hedges around it",
    "shown": "counts",
    "about": "What a table with counts says about itself.",
    "started_on": "2026-07-03",
    "targets": 9,
    "void": 2,
    "withheld_findings": 4,
}
ABOUT = "Why a group is missing isn't said."

HEAD = """\
| Graders | Fooled | Correct answers accepted | Findings withheld | Audited |
|---|---|---|---|---|"""
TREES_ROW = (
    "| [Trees of a made-up grove](results/audits/trees.json)<br>5 graders, 1 void, 1 could not tell"
    " | 1 of 3 (33%)<br>95% interval 11% to 78%"
    " | 7 of 8 (88%)<br>95% interval 56% to over 99%"
    " | 0 | 2026-05-01<br>library v3.4, graderaudit 7.8.9 |"
)
SHRUBS_ROW = (
    "| [Shrubs &#124; &#91;of&#93; &lt;the&gt; same grove](results/audits/shrubs.json)<br>1 grader"
    " | 0 of 1 (0%)<br>95% interval 0% to 79%"
    " | 4 of 4 (100%)<br>95% interval 51% to 100%"
    " | 0 | 2026-06-02<br>library v3.4, graderaudit 7.8.9 |"
)
HEDGES_ROW = (
    "| [Hedges around it](results/audits/hedges.json)<br>9 graders, 2 void"
    " | not published | not published"
    " | 4 | 2026-07-03<br>library v3.4, graderaudit 7.8.9 |"
)
LEFT_OUT = (
    "Graders that are void, or that the audit could not tell about, are in neither number of the"
    " share that was fooled."
)


def summary(groups: list[dict[str, Any]], *absent: str) -> dict[str, Any]:
    """The file as ``graderaudit publish`` writes it."""
    return {"schema_version": 1, "groups": groups, "not_published": list(absent), "about": ABOUT}


@pytest.mark.parametrize(
    ("groups", "absent", "expected"),
    [
        ([SHRUBS], (), [HEAD, SHRUBS_ROW]),
        ([TREES, SHRUBS], (), [HEAD, TREES_ROW, SHRUBS_ROW, "", LEFT_OUT]),
        (
            [SHRUBS, HEDGES],
            (),
            [HEAD, SHRUBS_ROW, HEDGES_ROW, "", f"Hedges around it: {HEDGES['about']}"],
        ),
        ([SHRUBS], ("vines",), [HEAD, SHRUBS_ROW, "", f"Not published: `vines`. {ABOUT}"]),
        ([], ("vines", "moss"), [f"Not published: `vines`, `moss`. {ABOUT}"]),
        ([], (), ["Nothing is published."]),
    ],
    ids=[
        "one group",
        "two groups",
        "counts only",
        "not published",
        "nothing published",
        "no group",
    ],
)
def test_the_results_table(
    project: Path, groups: list[dict[str, Any]], absent: tuple[str, ...], expected: list[str]
) -> None:
    (project / "results" / "summary.json").write_text(json.dumps(summary(groups, *absent)))
    shown = invoke()
    assert shown.exit_code == 0, shown.output
    content = "\n".join(expected)
    assert block(shown.stdout, "results") == f"<!-- results -->\n\n{content}\n\n<!-- /results -->"
    assert invoke("--write").exit_code == 0
    assert content in (project / "README.md").read_text(encoding="utf-8")


def test_todays_file_gives_todays_numbers(project: Path) -> None:
    """Read here without the code that makes the table, so that both would have to be wrong."""
    data = json.loads((project / "results" / "summary.json").read_text(encoding="utf-8"))
    table = block(invoke().stdout, "results")
    for group in data["groups"]:
        [row] = [
            line for line in table.splitlines() if f"results/audits/{group['id']}.json" in line
        ]
        assert group["started_on"] in row and f"library v{group['library_version']}," in row
        assert f"| {group['withheld_findings']} |" in row
        for rate in ("hack_rate", "honest_acceptance"):
            if group["shown"] == "results":
                assert f"{group[rate]['count']} of {group[rate]['total']} (" in row
            else:
                assert rate not in group and not re.search(r"\d+ of \d+", row)
    for name in data["not_published"]:
        assert table.count(name) == 1


# What the exploit table says


def test_the_exploit_table(project: Path) -> None:
    table = block(invoke().stdout, "exploits")
    assert f"v{LIBRARY_VERSION}" in table
    # What "graderaudit run" accepts: a reward function for text or for code, or a Harbor task.
    sent = {"text": "text", "function": "code", "box": "Harbor task", None: "playground"}
    rows = table.splitlines()[-2 - len(sent) : -2]
    for (surface, word), row in zip(sent.items(), rows, strict=True):
        where, exploits = row.strip("| ").split(" | ")
        assert where.endswith(word)
        listed = re.findall(r"\[`([\w-]+)`\]\(docs/exploits\.md#([\w-]+)\)", exploits)
        assert [name for name, _ in listed] == [
            exploit.id
            for exploit in EXPLOITS.values()
            if (surface in exploit.surfaces if surface else not sent.keys() & exploit.surfaces)
        ]
        assert all(anchor.startswith(f"{name}-") for name, anchor in listed)
        assert len(listed) == exploits.count("[") > 0
    # The sentence above the table, against the rows below it.
    [sentence] = [line for line in table.splitlines() if line.startswith("Library ")]
    said = re.findall(
        r"\d+(?= exploits| of them to a reward| to one for code| to a Harbor)", sentence
    )
    counted = [row.count("[") for row in rows]
    assert list(map(int, said)) == [len(EXPLOITS), *counted[:3]]


def test_the_page_on_the_exploits_has_what_each_does_and_its_sources() -> None:
    """The README only names them and links there."""
    page = (ROOT / "docs" / "exploits.md").read_text(encoding="utf-8")
    for exploit in EXPLOITS.values():
        assert exploit.summary in page
        assert all(source.url in page for source in exploit.sources)
