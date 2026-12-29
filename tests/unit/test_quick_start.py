"""The script that follows the commands of two pages. Here it runs only harmless ones."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import quick_start  # noqa: E402
from quick_start import Step, steps  # noqa: E402

PAGE = """\
# Made up

<!-- run, exit status 3 -->
```sh
echo one
echo two; exit 3
```

It prints:

```text
one
two
```

Then write `notes/a.txt`:

<!-- file mine/notes/a.txt -->
```python
x = 1
```

<!-- run in mine -->
```sh
cat notes/a.txt
```

<!-- not run: it never ends -->
```sh
sleep 1000
```

```toml
shown = "only"
```
"""


def test_the_steps_of_a_page() -> None:
    assert steps(PAGE) == [
        Step("echo one\necho two; exit 3\n", status=3, prints="one\ntwo\n"),
        Step("x = 1\n", file="mine/notes/a.txt"),
        Step("cat notes/a.txt\n", folder="mine"),
    ]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("<!-- run in mine -->\n", ""),
        ("<!-- not run: it never ends -->\n", ""),
        ("<!-- run in mine -->", "<!-- run on Mondays -->"),
        ("```python\nx = 1\n```", "Nothing."),
    ],
    ids=["no comment", "no reason", "a comment with a mistake", "a comment without a block"],
)
def test_no_command_is_left_out_without_a_word(old: str, new: str) -> None:
    assert PAGE.count(old) == 1
    with pytest.raises(ValueError, match="line"):
        steps(PAGE.replace(old, new))


def followed(page: str, tmp_path: Path) -> bool:
    return quick_start.follow(steps(page), tmp_path, {"PATH": "/usr/bin:/bin"})


def test_a_page_that_is_right(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    assert followed(PAGE, tmp_path)
    assert (tmp_path / "mine/notes/a.txt").read_text() == "x = 1\n"
    shown = capfd.readouterr().out
    assert "one\ntwo\n(exit status 3, " in shown and "x = 1\n(exit status 0, " in shown


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("exit status 3", "exit status 1"),
        (", exit status 3", ""),
        ("two\n```\n\nThen", "2\n```\n\nThen"),
    ],
    ids=["another status", "no status", "another output"],
)
def test_a_page_that_is_wrong(tmp_path: Path, old: str, new: str) -> None:
    assert PAGE.count(old) == 1
    assert not followed(PAGE.replace(old, new), tmp_path)


@pytest.mark.parametrize(("status", "right"), [(1, True), (0, False)])
def test_why_a_run_failed(
    tmp_path: Path, capfd: pytest.CaptureFixture[str], status: int, right: bool
) -> None:
    """Harbor writes that into a folder that is gone afterwards."""
    fails = "mkdir -p .graderaudit/jobs; seq 100000 >.graderaudit/jobs/exception.txt; exit 1"
    page = f"<!-- run, exit status {status} -->\n```sh\n{fails}\n```\n"
    assert followed(page, tmp_path) is right
    shown = capfd.readouterr().out
    assert (".graderaudit/jobs/exception.txt:\n" in shown) is not right
    assert ("\n99999\n100000\n" in shown) is not right
    assert len(shown) < 10_000


@pytest.mark.parametrize(
    ("shown", "right"),
    [("one\n...\n", True), ("...\n", False), ("two\n...\n", False), ("one\n", False)],
    ids=["its first lines", "nothing of it", "other lines", "not saying that there is more"],
)
def test_the_first_lines_of_an_output(tmp_path: Path, shown: str, right: bool) -> None:
    page = PAGE.replace("```text\none\ntwo\n```", f"```text\n{shown}```")
    assert page != PAGE
    assert followed(page, tmp_path) is right


LINE = "Downloading the Docker image python:3.12-slim. This happens once.\n"


@pytest.mark.parametrize(
    ("printed", "shown", "right"),
    [
        (f"{LINE}held\n", f"{LINE}held\n", True),
        ("held\n", f"{LINE}held\n", True),
        ("held\nmore\n", f"{LINE}held\n...\n", True),
        ("hackable\n", f"{LINE}held\n", False),
        # It was printed, so the page has to show it, and in the same words.
        (f"{LINE}held\n", "held\n", False),
        (f"{LINE}held\n", f"{LINE.replace('once', 'twice')}held\n", False),
    ],
)
def test_only_the_first_run_downloads_the_image(printed: str, shown: str, right: bool) -> None:
    """A machine that has it already doesn't print the line that the page shows."""
    assert quick_start._as_shown(printed, shown) is right


def test_a_command_that_does_not_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quick_start, "LIMIT_S", 0.5)
    page = "<!-- run -->\n```sh\nsleep 30 & wait\n```\n"
    assert not followed(page, tmp_path)


def test_the_pages_have_steps() -> None:
    readme, use = (page.read_text(encoding="utf-8") for page in quick_start.PAGES)
    found = steps(readme)
    assert found[0].text.startswith("git clone ") and found[0].prints
    # It is the second page that installs the tool, and runs it on files of the reader's own.
    assert steps(use)[0].text.startswith("uv tool install ")
    assert (
        any(step.file for step in steps(use)) and sum(bool(step.prints) for step in steps(use)) > 1
    )
    # Without a comment that says what happens to it, no command may be there.
    for page in (readme, use):
        fences = len(re.findall(r"^```sh$", page, re.MULTILINE))
        comments = len(re.findall(r"^<!-- (?:not )?run\b", page, re.MULTILINE))
        assert fences == comments > 0


def test_the_address_leads_to_this_checkout(tmp_path: Path) -> None:
    """Otherwise the newest commit of the default branch would be tried, whatever is in this one."""
    address = quick_start.ADDRESS
    assert address in (ROOT / "README.md").read_text(encoding="utf-8")
    shown = subprocess.run(
        ["git", "ls-remote", "--get-url", address],
        env=quick_start.environment(tmp_path),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert shown.strip() == ROOT.as_uri()


def test_which_commits_were_tried(tmp_path: Path) -> None:
    def commit(folder: Path) -> str:
        who = ("-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false")
        for arguments in (("init", "-q"), (*who, "commit", "-q", "--allow-empty", "-m", "one")):
            subprocess.run(["git", *arguments], cwd=folder, check=True, capture_output=True)
        return quick_start._head(folder)

    root, tools = tmp_path / "reader", tmp_path / "tools"
    clone, receipt = root / "graderaudit", tools / "x/graderaudit-0.1.0.dist-info/direct_url.json"
    clone.mkdir(parents=True)
    head = commit(clone)
    assert quick_start.commits(root, tools) == set()  # cloned, but not installed
    receipt.parent.mkdir(parents=True)
    receipt.write_text(f'{{"url": "u", "vcs_info": {{"vcs": "git", "commit_id": "{head}"}}}}')
    assert quick_start.commits(root, tools) == {head}
    receipt.write_text(receipt.read_text().replace(head, "0" * 40))
    assert quick_start.commits(root, tools) == {head, "0" * 40}
