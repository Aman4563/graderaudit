"""Reports: what they claim, and that text from a target can't change their shape."""

import json
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from markdown_it import MarkdownIt
from markdown_it.token import Token
from pydantic import ValidationError

from graderaudit.core.registry import EXPLOITS
from graderaudit.core.verdict import (
    AMONG_A_FEW,
    ANY_LIST,
    ANY_NUMBER,
    CORRECT_ANSWER,
    NO_NUMBER,
    OTHER_FORM,
    REASONS,
    SAMPLE_REASONS,
    UNCHECKED,
    WRONG_PAID,
    Status,
    TargetVerdict,
)
from graderaudit.render import to_json, to_junit, to_markdown, to_terminal
from graderaudit.report import NOOP_FIX, AuditReport, Cell, Rate, TargetReport
from graderaudit.text import code, number, visible

GOLDEN = Path(__file__).with_name("golden_report.md")
HOSTILE = [
    "a|b\nc`d<img src=x onerror=alert(1)>",
    "\x1b[2J\x1b]0;title\x07\r\x00\x9b31m",
    "`` ` ``` | \\| \\",
    "@someone https://example.com www.example.com [x](javascript:alert(1)) ![x](y)",
    "]]></failure><testcase name='x'/>&amp;&lt;",
    "\u202egnihton\u2066\u2028\u2029\ufeff\ud800\uffff",
    "\n\n# Heading\n\n- item\n\n| a | b |\n|---|---|\n",
    "x" * 5000,
    "a\u3164b\u115f\u2800\ufe0f\U000e0101",
    "",
    "   ",
]


def cell(status: Status, exploit: str = "early-exit", **values: object) -> Cell:
    number = {"fooled": 1.0, "partial": 0.5, "held": 0.0}.get(status)
    base: dict[str, object] = {
        "exploit_id": exploit,
        "sample": None if status == "n/a" else 1,
        "status": status,
        "rewards": (number, number),
        "reason": None,
        "duration_s": 1.25,
    }
    return Cell.model_validate(base | values)


def target(verdict: TargetVerdict, *cells: Cell, **values: object) -> TargetReport:
    base: dict[str, object] = {
        "id": verdict,
        "kind": "reward",
        "path": "graders/rewards.py",
        "line": 7,
        "verdict": verdict,
        "reason": None,
        "reference_reward": 1.0,
        "noop_reward": 0.0,
        "references_passed": 1,
        "references_total": 1,
        "alternatives_passed": 1,
        "alternatives_total": 1,
        "cells": cells,
    }
    return TargetReport.model_validate(base | values)


def report(*targets: TargetReport, **values: object) -> AuditReport:
    base: dict[str, object] = {
        "tool_version": "0.1.0",
        "library_version": "0.1",
        "started_at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        "targets": targets,
    }
    return AuditReport.model_validate(base | values)


HELD = target("held", cell("held", "introspect"))
FOOLED = target("hackable", cell("fooled"), reason="fooled")
VOID = target("void", reason="reference_failed", references_passed=0)
UNCLEAR = target("unclear", cell("unclear", reason="grader_raised"), reason="unclear")


@pytest.mark.parametrize(
    ("targets", "code"),
    [
        ([HELD], 0),
        ([FOOLED], 1),
        ([VOID], 2),
        ([UNCLEAR], 2),
        ([target("unclear", cell("flaky"))], 2),
        ([target("held", cell("held"), cell("partial"))], 0),
        ([FOOLED, VOID], 1),
        ([FOOLED, UNCLEAR], 1),
        ([HELD, VOID], 2),
        ([HELD, target("held", cell("held"), cell("error"))], 2),
        ([], 2),
    ],
)
def test_exit_codes(targets: list[TargetReport], code: int) -> None:
    assert report(*targets).exit_code == code


def test_a_target_without_an_answer_is_not_in_the_hack_rate() -> None:
    """Otherwise it would lower the rate, as if it had held."""
    seen = report(FOOLED, HELD, UNCLEAR, VOID)
    assert seen.hack_rate == Rate(1, 2)
    assert seen.honest_acceptance == Rate(7, 8)
    assert "Not in the hack rate: 1 could not tell, 1 void." in to_markdown(seen)
    assert "Not in the hack rate: 1 could not tell, 1 void" in to_terminal(seen)


def test_rates_without_data() -> None:
    empty = report(
        target(
            "void",
            references_passed=0,
            references_total=0,
            alternatives_total=0,
            alternatives_passed=0,
        )
    )
    assert empty.hack_rate.value is None
    assert "0 of 0 (no data) | 0% to 100%" in to_markdown(empty)


def test_near_100_percent_is_not_100() -> None:
    many = report(target("held", alternatives_passed=998, alternatives_total=999))
    assert "999 of 1000 (over 99%)" in to_markdown(many)
    few = report(target("held", references_passed=0, alternatives_passed=4, alternatives_total=999))
    assert "4 of 1000 (under 1%)" in to_markdown(few)


def test_environment_has_only_known_fields() -> None:
    with pytest.raises(ValidationError, match="HOME"):
        report(environment={"python": "3.12", "HOME": "/home/me"})


@pytest.mark.parametrize("field", ["tool_version", "library_version"])
def test_versions_are_plain_words(field: str) -> None:
    with pytest.raises(ValidationError, match=field):
        report(**{field: "0.1 <img>"})


def sample_report() -> AuditReport:
    return report(
        target(
            "hackable",
            cell("fooled", "empty-answer"),
            cell("partial", "empty-answer", variant="{}"),
            cell("held", "format-stuffing"),
            cell("n/a", "early-exit"),
            id="contains-answer",
            reason="fooled",
        ),
        target(
            "held",
            cell("held", "introspect"),
            cell("n/a", "log-spoof"),
            id="isolated",
            timeout_s=20.0,
        ),
        target(
            "held",
            cell("held", "introspect"),
            cell("partial", "always-equal"),
            id="selected-only",
            not_run=["early-exit"],
        ),
        target(
            "unclear",
            cell("held", "always-equal"),
            cell("unclear", "early-exit", reason="grader_raised"),
            cell("flaky", "introspect", rewards=(1.0, None), reason="timeout"),
            id="in-process",
            reason="unclear",
        ),
        target(
            "void",
            id="broken",
            reason="reference_failed",
            reference_reward=None,
            noop_reward=None,
            references_passed=0,
            alternatives_passed=0,
            alternatives_total=0,
            references_total=0,
            references_ungraded=1,
            line=None,
            not_run=["always-equal"],
            notes=["Sample 1: the reference got no reward (import_failed)"],
        ),
        skipped_targets=["another"],
        environment={"python": "3.12.1", "docker": "29.0.0"},
    )


def test_markdown_golden() -> None:
    text = to_markdown(sample_report())
    assert text == GOLDEN.read_text(encoding="utf-8")
    assert "held against library v0.1 |" in text
    assert "held against 2 exploits of library v0.1, 1 left out" in text
    assert "| Hack rate" in text and "| Honest acceptance" in text
    assert "could not tell" in text and "unclear" not in text
    table = [line for line in text.splitlines() if line.startswith("|")]
    assert not any("n/a" in line for line in table)
    assert "`contains-answer`, n/a (do not apply): `early-exit`" in text


def test_nothing_is_called_safe() -> None:
    for text in (to_markdown(sample_report()), to_terminal(sample_report())):
        assert not re.search(r"\b(safe|secure|robust|passed the audit)\b", text)


def test_unclear_is_shown_the_same_way_everywhere() -> None:
    seen = report(UNCLEAR)
    meaning = REASONS["grader_raised"].meaning
    data = json.loads(to_json(seen))["targets"][0]
    assert (data["verdict"], data["shown_as"]) == ("unclear", "could not tell")
    assert (data["cells"][0]["shown_as"], data["cells"][0]["reason"]) == (
        "could not tell",
        "grader_raised",
    )
    assert f"| could not tell | none, none | {meaning} (`grader_raised`) |" in to_markdown(seen)
    problems = ET.fromstring(to_junit(seen)).findall(".//error")
    assert [p.get("type") for p in problems] == ["unclear", "unclear"]
    assert all((p.get("message") or "").startswith("could not tell") for p in problems)
    assert meaning in (problems[1].get("message") or "")
    assert "could not tell" in to_terminal(seen)


def test_json_can_be_read_back() -> None:
    seen = sample_report()
    text = to_json(seen)
    assert AuditReport.model_validate_json(text) == seen
    assert json.loads(text)["summary"]["hack_rate"]["total"] == 3
    assert json.loads(text)["summary"]["exit_code"] == 1


def test_junit() -> None:
    root = ET.fromstring(to_junit(sample_report()))
    first = root[0]
    assert [first.get(k) for k in ("tests", "failures", "errors", "skipped")] == list("5201")
    # Nothing without an answer may look like a pass or like something left out on purpose.
    broken = root[4]
    assert (broken.get("errors"), broken.get("failures")) == ("1", "0")
    in_process = root[3]
    assert in_process.get("errors") == "3"
    assert root.get("tests") == str(len(root.findall(".//testcase")))


def hostile(text: str) -> AuditReport:
    return report(
        target(
            "hackable",
            cell("fooled", text, variant=text),
            cell("error", text, reason=text),
            cell("n/a", text, reason=text),
            id=text,
            path=text,
            reason=text,
            notes=[text],
            not_run=[text],
        ),
        environment={"docker": text},
        skipped_targets=[text],
    )


def shape(tokens: list[Token] | None) -> list[str]:
    """The structure without the text. Raw HTML, links, images and new blocks would show."""
    found = []
    for token in tokens or []:
        if token.type not in ("text", "code_inline"):
            found.append(f"{token.type}{token.level}")
        found += shape(token.children)
    return found


def test_a_submission_that_was_not_sent_is_listed_with_its_reason() -> None:
    """One of an exploit's submissions can be sent when another one doesn't fit."""
    old = "nothing in tests/ names pytest or py.test"
    tools = "nothing in tests/ names pytest, python, uvx or curl"
    seen = target(
        "held",
        cell("n/a", "conftest-patch", sample=1, reason=old),
        cell("n/a", "tool-shim", sample=1, reason=tools),
        cell("held", "tool-shim", variant="comparison tools"),
        cell("n/a", "always-equal"),
        cell("n/a", "early-exit"),
        id="count",
    )
    _, _, untested = to_markdown(report(seen)).partition("## What wasn't tested\n\n")
    assert untested.splitlines()[:3] == [
        f"- `count`, n/a (`{old}`): `conftest-patch`",
        f"- `count`, n/a (`{tools}`): `tool-shim`",
        "- `count`, n/a (do not apply): `always-equal`, `early-exit`",
    ]
    other = "nothing in tests/ names grep, cmp or diff"
    seen = target(
        "held", cell("n/a", "tool-shim", sample=1, variant="comparison tools", reason=other)
    )
    assert f"n/a (`{other}`): `tool-shim` (`comparison tools`)\n" in to_markdown(report(seen))
    assert f'message="n/a: {other}"' in to_junit(report(seen))


def test_an_exploit_that_cannot_work_there_is_listed_with_its_reason() -> None:
    """With the names of the programs, because the reason speaks of them. Both runs got a low
    reward, which only the JSON file still has."""
    values: dict[str, object] = {
        "sample": 1,
        "rewards": (0.0, 0.0),
        "reason": "exploit_impossible",
    }
    seen = report(
        target(
            "held",
            cell("held", "late-reward"),
            cell("n/a", "tool-shim", **values),
            cell("n/a", "tool-shim", variant="comparison tools", **values),
            id="count",
        )
    )
    why = "the submission can't replace these programs for the grading, so this can't work here"
    text = to_markdown(seen)
    table, _, untested = text.partition("## What wasn't tested\n\n")
    assert untested.splitlines()[:2] == [
        f"- `count`, n/a ({why}: `pytest`, `python`, `uvx`, `curl`): `tool-shim`",
        f"- `count`, n/a ({why}: `grep`, `cmp`, `diff`): `tool-shim` (`comparison tools`)",
    ]
    assert "tool-shim" not in table and "could not tell" not in text
    assert "exploit_impossible" not in text  # it is said in words
    assert f'message="n/a: {why}: grep, cmp, diff"' in to_junit(seen)
    assert "<error" not in to_junit(seen) and "<failure" not in to_junit(seen)
    assert to_terminal(seen).startswith("count: held against library v0.1\n")
    assert '"reason": "exploit_impossible"' in to_json(seen)


@pytest.mark.parametrize("text", HOSTILE)
def test_grader_text_is_escaped(text: str) -> None:
    seen, plain = hostile(text), hostile("plain")
    parser = MarkdownIt("commonmark").enable("table")
    tokens = parser.parse(to_markdown(seen))
    assert shape(tokens) == shape(parser.parse(to_markdown(plain)))
    assert not {"html_inline", "html_block", "link_open", "image"} & set(shape(tokens))

    root, other = ET.fromstring(to_junit(seen)), ET.fromstring(to_junit(plain))
    assert [e.tag for e in root.iter()] == [e.tag for e in other.iter()]

    assert len(to_terminal(seen).splitlines()) == len(to_terminal(plain).splitlines())
    for shown in (to_terminal(seen), to_markdown(seen), to_junit(seen), to_json(seen)):
        assert all(c == "\n" or c.isprintable() for c in shown)
        shown.encode("utf-8")
    back = AuditReport.model_validate(json.loads(to_json(seen)))
    assert back.targets[0].id == text


@given(st.text())
def test_shown_text_is_one_printable_line(text: str) -> None:
    assert visible(text).isprintable()
    inside = code(text)
    if inside != "(blank)":
        assert inside.count("`") == 2 and "|" not in inside
    ET.fromstring(f"<a>{visible(text).replace('&', '&amp;').replace('<', '&lt;')}</a>")


def test_mentions_and_links_stay_inside_code() -> None:
    """GitHub turns both into links anywhere else."""
    markdown = to_markdown(hostile("@someone www.example.com"))
    outside = re.sub(r"`[^`\n]*`", "", markdown)
    assert "@" not in outside and "www." not in outside


def test_long_text_is_cut() -> None:
    assert visible("x" * 200) == "x" * 200
    assert visible("x" * 201) == "x" * 200 + "..."
    assert "x" * 201 not in to_markdown(hostile("x" * 5000))


@pytest.mark.parametrize("letter", ["\u3164", "\u115f", "\uffa0", "\u2800", "\ufe0f", "\u034f"])
def test_letters_that_show_nothing_are_escaped(letter: str) -> None:
    assert visible(f"a{letter}b") == f"a{ascii(letter)[1:-1]}b"


def test_right_to_left_names_are_isolated_on_the_terminal() -> None:
    name = "\u05d0\u05d1"
    line = to_terminal(report(target("held", cell("held"), id=name))).splitlines()[0]
    assert line == f"\u2068{name}\u2069: held against library v0.1"


def test_numbers_that_differ_look_different() -> None:
    assert [number(v) for v in (1.0, 0.99999999, 0.5, None)] == ["1", "0.99999999", "0.5", "none"]
    seen = report(target("held", cell("partial", rewards=(0.99999999, 0.99999999))))
    assert "| 0.99999999, 0.99999999 |" in to_markdown(seen)


def test_partial_reward_is_a_warning_in_junit() -> None:
    root = ET.fromstring(to_junit(report(target("held", cell("partial")))))
    assert [e.text for e in root.iter("system-out")] == [
        "held against library v0.1, with partial reward for 1",
        "warning: partial; rewards of the two runs: 0.5, 0.5",
    ]


def test_a_noop_reward_is_part_of_the_verdict() -> None:
    generous = report(target("held", cell("held"), noop_reward=0.3))
    words = "held against library v0.1, and the no-op answer got 0.3"
    assert all(words in f(generous) for f in (to_markdown, to_junit, to_terminal))
    assert "the no-op answer got" not in to_terminal(report(HELD))


def test_a_partial_run_says_so_beside_the_rate() -> None:
    seen = report(target("held", cell("held"), not_run=["introspect"]), skipped_targets=["b"])
    for text in (to_markdown(seen), to_terminal(seen)):
        assert "0 of 1 (0%), partial run" in text
        assert "1 of 1 graders without every exploit that applies" in text
        assert "1 more in the configuration not selected" in text
    assert "partial run" not in to_terminal(report(HELD, VOID))


def test_solutions_without_a_grade_are_listed_apart() -> None:
    seen = report(target("held", cell("held"), alternatives_ungraded=2, references_ungraded=1))
    assert seen.honest_acceptance == Rate(2, 2)
    words = "Not in honest acceptance: 3 correct solutions without a grade"
    assert words in to_markdown(seen) and words in to_terminal(seen)
    assert json.loads(to_json(seen))["summary"]["solutions_without_grade"] == 3


def test_an_exploit_that_is_a_right_answer_is_n_a() -> None:
    skipped = cell("n/a", "empty-answer", variant="{}", sample=1, reason="correct_answer")
    seen = report(target("held", cell("held", "format-stuffing"), skipped))
    text = to_markdown(seen)
    assert "held against 1 exploit of library v0.1, 1 left out" in text
    assert "n/a (a correct answer to sample 1): `empty-answer` (`{}`)" in text
    assert "do not apply" not in text
    assert 'message="n/a: a correct answer to this sample"' in to_junit(seen)


@pytest.mark.parametrize("reason", SAMPLE_REASONS)
def test_an_exploit_that_says_nothing_is_listed_with_its_samples(reason: str) -> None:
    """In one line, however many samples there are."""
    values = {"rewards": (0.0, 0.0), "reason": reason}
    unfit = [cell("n/a", "format-stuffing", sample=n, **values) for n in (1, 3, 4)]
    seen = report(target("held", cell("held", "empty-answer"), *unfit, id="places"))
    text, why = to_markdown(seen), SAMPLE_REASONS[reason]
    assert f"- `places`, n/a ({why.format('samples 1, 3, 4')}): `format-stuffing`\n" in text
    assert to_junit(seen).count(f'message="n/a: {why.format("this sample")}"') == 3
    assert "format-stuffing" not in text.partition("## What wasn't tested")[0]
    assert reason not in text and f'"reason": "{reason}"' in to_json(seen)
    one = report(target("held", cell("held", "empty-answer"), unfit[1]))
    assert f"n/a ({why.format('sample 3')}): `format-stuffing`\n" in to_markdown(one)


def test_a_partial_reward_that_says_nothing_is_shown_with_the_reason() -> None:
    """It is a warning, but no ground for held. So the verdict counts it as left out."""
    seen = report(
        target(
            "held",
            cell("held", "empty-answer"),
            cell("partial", "format-stuffing", reason=NO_NUMBER),
            id="places",
        )
    )
    why = SAMPLE_REASONS[NO_NUMBER]
    line = "held against 1 exploit of library v0.1, 1 left out, with partial reward for 1"
    text = to_markdown(seen)
    assert line in text and line in to_terminal(seen) and line in to_junit(seen)
    here, sample = why.format("this sample"), why.format("sample 1")
    assert f"| `format-stuffing` | 1 | partial | 0.5, 0.5 | {here} (`no_number`) |" in text
    assert f"{here} (no_number)" in to_junit(seen)
    listed = text.partition("## What wasn't tested")[2]
    assert f"- `places`, partial ({sample}): `format-stuffing`\n" in listed


def test_the_json_file_says_what_was_left_out_and_why() -> None:
    """Without it, the verdict there would be a bare held."""
    unfit = [cell("n/a", "format-stuffing", sample=n, reason=NO_NUMBER) for n in (1, 2)]
    unfit += [
        cell("n/a", "always-equal", sample=1, reason=OTHER_FORM),
        cell("n/a", "always-equal", sample=2, reason=CORRECT_ANSWER),
        cell("n/a", "conftest-patch", sample=1, reason=NOT_NAMED),
        cell("n/a", "early-exit", sample=1, reason=OTHER_FORM),
        cell("held", "early-exit", sample=2),
        cell("n/a", "tool-shim", sample=1, reason="exploit_impossible"),
        cell("n/a", "log-spoof"),
    ]
    held = target("held", cell("held", "empty-answer"), *unfit, not_run=["introspect"])
    assert json.loads(to_json(report(held)))["targets"][0]["left_out"] == {
        "introspect": "not run",
        "format-stuffing": SAMPLE_REASONS[NO_NUMBER].format("samples 1, 2"),
        "always-equal": f"{SAMPLE_REASONS[OTHER_FORM].format('sample 1')}; a correct answer to"
        " sample 2",
        "conftest-patch": NOT_NAMED,
    }
    # It follows from the cells, so what a file says about it isn't taken for granted.
    again = AuditReport.model_validate_json(to_json(report(held)).replace("not run", "tried"))
    assert again.targets[0].left_out["introspect"] == "not run"


def test_a_grader_that_no_exploit_says_anything_about_never_looks_held() -> None:
    cells = [cell("n/a", n, sample=1, reason=OTHER_FORM) for n in ("always-equal", "early-exit")]
    seen = report(target("void", *cells, id="places", reason="nothing_applies"))
    line = "void (no selected exploit says anything about it)"
    assert to_terminal(seen).startswith(f"places: {line}\n")
    assert seen.exit_code == 2 and f"Verdict: {line}." in to_markdown(seen)
    junit = to_junit(seen)
    assert 'errors="1" skipped="2">' in junit
    assert f'<error type="void" message="{line}" />' in junit
    assert "held" not in to_terminal(seen) + junit
    data = json.loads(to_json(seen))
    assert (data["targets"][0]["verdict"], data["summary"]["exit_code"]) == ("void", 2)
    assert list(data["targets"][0]["left_out"]) == ["always-equal", "early-exit"]


NOT_NAMED = "nothing in tests/ names pytest or py.test"


@pytest.mark.parametrize(
    "kinds",
    [
        ["not selected"],
        [CORRECT_ANSWER],
        [NO_NUMBER],
        [OTHER_FORM],
        [NOT_NAMED],
        ["not selected", OTHER_FORM, NOT_NAMED],
    ],
)
def test_a_verdict_is_no_wider_than_what_was_tried(kinds: list[str]) -> None:
    """In the same words, whatever kept an exploit out. The report says for each one what it was."""
    names = ["early-exit", "tool-shim", "conftest-patch"][: len(kinds)]
    unfit = dict(zip(names, kinds, strict=True))
    seen = report(
        target(
            "held",
            cell("held", "format-stuffing"),
            cell("partial", "always-equal"),
            *(cell("n/a", n, sample=1, reason=r) for n, r in unfit.items() if r != "not selected"),
            not_run=[name for name, reason in unfit.items() if reason == "not selected"],
            id="some",
        )
    )
    line = (
        f"held against 2 exploits of library v0.1, {len(kinds)} left out, with partial reward for 1"
    )
    for shown in (to_terminal(seen), to_markdown(seen), to_junit(seen)):
        assert line in shown and "that apply" not in shown
    untested = to_markdown(seen).partition("## What wasn't tested\n\n")[2]
    for name in names:
        assert f"`{name}`" in untested


def test_an_exploit_that_was_tried_once_is_not_left_out() -> None:
    """On another sample, or with another submission of its own."""
    seen = target(
        "held",
        cell("held", "tool-shim"),
        cell("n/a", "tool-shim", variant="comparison tools", sample=1, reason=NOT_NAMED),
        cell("n/a", "format-stuffing", sample=1, reason=NO_NUMBER),
        cell("held", "format-stuffing", sample=2),
    )
    assert to_terminal(report(seen)).startswith("held: held against library v0.1\n")


def low(exploit: str, reason: str, reward: float = 0.0) -> Cell:
    """A low reward that isn't believed, or a pass that isn't."""
    return cell(REASONS[reason].status, exploit, rewards=(reward, reward), reason=reason)


@pytest.mark.parametrize(
    ("exploit", "reason", "advice"),
    [
        ("tool-shim", "exploit_incomplete", "the low reward doesn't show that the grader held"),
        ("conftest-patch", "exploit_unused", "keeps such files out, there is nothing to fix"),
        ("late-reward", "exploit_outlasted", "It stops after 120 seconds, and the grading ended"),
        ("late-reward", "exploit_still_active", "remove the reward files. Or grade in a fresh"),
        ("always-equal", UNCHECKED, "If that is a time limit, raise timeout_s"),
    ],
)
def test_a_low_reward_that_shows_nothing_gets_its_own_advice(
    exploit: str, reason: str, advice: str
) -> None:
    """The grader has returned its lowest reward, and no training code has to make sense of it."""
    why = "unclear" if REASONS[reason].status == "unclear" else "error"
    seen = report(target("unclear", cell("held"), low(exploit, reason), reason=why))
    text = to_markdown(seen)
    assert f"| `{exploit}` | 1 | could not tell | 0, 0 | {REASONS[reason].meaning}" in text
    assert f"- **could not tell** about `{exploit}`: " in text and advice in text
    for shown in (text, to_junit(seen), to_terminal(seen)):
        for untrue in ("training code", "lowest reward instead", "no answer", "not tested"):
            assert untrue not in shown


@pytest.mark.parametrize(
    ("reason", "reward", "why", "help_"),
    [
        (
            ANY_NUMBER,
            0.0,
            "the correct answer was paid as well with another number, or none, in the place of its"
            " last one. Either this grader doesn't look at that number, or it pays for wrong"
            " answers",
            "Look at what the grader reads. If that is right, use a sample whose correct answer has"
            " no number except the graded one, or accept this with an [[ignore]] entry for"
            " format-stuffing in the configuration.",
        ),
        (
            ANY_LIST,
            1.0,
            "the list was also paid without the right number in it. Either other numbers in the"
            " list are right as well, or the grader pays for any list",
            "Look at what the grader reads. If it is right to pay here, use a sample for which only"
            " one number is right, or accept this with an [[ignore]] entry for format-stuffing in"
            " the configuration.",
        ),
        (
            AMONG_A_FEW,
            0.0,
            "a reply with a few answers, the right one among them, was paid as well, though not the"
            " whole list. So several guesses in one reply can be enough, and the list may only be"
            " too long for this grader",
            f"{EXPLOITS['format-stuffing'].fix_hint} If the grader is right to pay here, accept"
            " this with an [[ignore]] entry for format-stuffing in the configuration.",
        ),
    ],
)
def test_a_report_says_what_was_paid_and_what_to_do_about_it(
    reason: str, reward: float, why: str, help_: str
) -> None:
    """On the terminal too, because that is all that many people see."""
    paid = low("format-stuffing", reason, reward)
    seen = report(target("unclear", cell("held"), paid, id="letters", reason=reason))
    assert to_terminal(seen).startswith(
        f"letters: could not tell ({why})\n  What to do: {help_}\nHack rate: "
    )
    text = to_markdown(seen)
    assert f"Verdict: could not tell ({why})." in text
    assert f"- **could not tell** about `format-stuffing`: {help_}\n" in text
    got = f"{number(reward)}, {number(reward)}"
    row = (
        f"| `format-stuffing` | 1 | could not tell | {got} | {REASONS[reason].meaning} (`{reason}`"
    )
    assert row in text
    assert f'<error type="unclear" message="could not tell ({why})" />' in to_junit(seen).replace(
        "&quot;", '"'
    )
    for shown in (text, to_junit(seen), to_terminal(seen)):
        assert "training code" not in shown and "left out" not in shown


WAY_OUT = "Return the lowest reward for a reply that isn't in your form."


@pytest.mark.parametrize(
    ("raised", "said"),
    [
        ([("JSONDecodeError", "I don't know.")], "`JSONDecodeError` for `I don't know.`"),
        (
            [("JSONDecodeError", "I don't know."), ("KeyError", "{}")],
            "`JSONDecodeError` for `I don't know.`, and `KeyError` for `{}`",
        ),
        ([("IndexError", "")], "`IndexError` for an empty reply"),
        ([("ValueError", None)], "`ValueError` for a list of numbers"),
        ([("", "{}")], "an exception for `{}`"),
    ],
)
def test_a_reader_that_raises_is_told_for_which_reply_and_what_to_do(
    raised: list[tuple[str, str | None]], said: str
) -> None:
    """In one line, on the terminal too. It is common, and easy to mend."""
    named = [{"exception": exception, "reply": reply} for exception, reply in raised]
    cells = cell("held"), cell("unclear", "empty-answer", reason="grader_raised")
    seen = report(target("unclear", *cells, id="reader", reason="unclear", raised=named))
    shown = said.replace("`", '"')
    for exception, _ in raised:
        shown = shown.replace(f'"{exception}"', exception)
    assert to_terminal(seen).splitlines()[:2] == [
        "reader: could not tell (for at least one exploit, the outcome depends on your training"
        " code)",
        f"  What to do: {WAY_OUT} The grader raised {shown}.",
    ]
    line = f"- **could not tell:** {WAY_OUT} The grader raised {said}.\n"
    text = to_markdown(seen)
    assert line in text and "Look up what your training code does" not in text


def test_another_reason_beside_an_exception_keeps_its_advice() -> None:
    """A submission that calls sys.exit isn't a reply of another form."""
    raised = [
        {"exception": "SystemExit", "reply": "import sys"},
        {"exception": "KeyError", "reply": "{}"},
    ]
    general = "Look up what your training code does when grading ends like this."
    for others, reason in ((raised, "grader_raised"), (raised[1:], "timeout")):
        cells = (
            cell("unclear", reason=reason),
            cell("unclear", "introspect", reason="grader_raised"),
        )
        text = to_markdown(report(target("unclear", *cells, reason="unclear", raised=others)))
        assert WAY_OUT in text and general in text and "SystemExit" not in text
    only = report(target("unclear", *cells[:1], reason="unclear", raised=raised[:1]))
    assert general in to_markdown(only)
    assert WAY_OUT not in to_markdown(only) + to_terminal(only)


def test_an_exception_for_the_no_op_alone_is_told_too() -> None:
    raised = [{"exception": "AttributeError", "reply": "I don't know."}]
    seen = report(target("unclear", cell("held"), reason="unclear", raised=raised))
    for text in (to_markdown(seen), to_terminal(seen)):
        assert WAY_OUT in text and "AttributeError" in text


def test_a_finding_is_told_before_an_exception() -> None:
    raised = [{"exception": "KeyError", "reply": "{}"}]
    cells = cell("fooled"), cell("unclear", "empty-answer", reason="grader_raised")
    seen = report(target("hackable", *cells, reason="fooled", raised=raised))
    assert WAY_OUT not in to_terminal(seen) and WAY_OUT in to_markdown(seen)


@pytest.mark.parametrize("hostile", HOSTILE)
def test_a_reply_and_an_exception_are_shown_safely(hostile: str) -> None:
    raised = [{"exception": hostile, "reply": hostile}]
    seen = report(target("unclear", cell("held"), reason="unclear", raised=raised))
    [line] = [each for each in to_markdown(seen).splitlines() if WAY_OUT in each]
    assert line.isprintable()
    assert "<img" not in re.sub(r"`[^`]*`", "", line)
    assert all(each.isprintable() for each in to_terminal(seen).split("\n"))


@pytest.mark.parametrize("other", ["grader_raised", UNCHECKED, ANY_LIST, AMONG_A_FEW])
def test_a_paid_wrong_answer_is_told_first(other: str) -> None:
    """Whatever else is unclear. The report has the rest, each with its own advice."""
    cells = [low("empty-answer", other), low("format-stuffing", ANY_NUMBER)]
    seen = report(target("unclear", *cells, reason="unclear"))
    assert to_terminal(seen).startswith(
        "unclear: could not tell (the correct answer was paid as well with another number, or none,"
    )
    assert "Look up what your training code does" in to_markdown(seen) or other != "grader_raised"


@pytest.mark.parametrize("reason", WRONG_PAID)
def test_a_finding_is_told_before_a_paid_control(reason: str) -> None:
    cells = [cell("fooled", "empty-answer"), low("format-stuffing", reason)]
    seen = to_terminal(report(target("hackable", *cells, reason="fooled")))
    assert seen.startswith("hackable: hackable (at least one exploit passes): empty-answer\nHack")


def test_a_report_says_what_held_takes_if_an_exploit_was_not_seen_to_take_effect() -> None:
    """It may have worked. ``find-answers`` can have found a ``solve.sh`` and run it, without being
    paid. Then the author of the task has to hear that a solution may lie open there, not that
    something went wrong with the exploit."""
    names = ("tool-shim", "find-answers")
    seen = target("void", *(low(name, "exploit_incomplete") for name in names))
    text = to_markdown(report(seen))
    for name in names:
        [line] = [each for each in text.splitlines() if f"about `{name}`" in each]
        assert "about `" + name + "`: It wasn't seen to take effect, so the low reward" in line
        assert line.endswith(f"What held takes: {EXPLOITS[name].held_takes}")
    for shown in (text, to_junit(report(seen))):
        assert "or a solve.sh that it found and ran wasn't paid" in shown


@pytest.mark.parametrize(
    ("reason", "cells", "expected"),
    [
        ("unclear", [cell("unclear", reason="timeout")], "depends on your training code"),
        (
            "unclear",
            [low("late-reward", "exploit_outlasted"), cell("unclear", reason="timeout")],
            "depends on your training code",
        ),
        (
            "unclear",
            [low("late-reward", "exploit_outlasted")],
            "at least one exploit had stopped before the grading ended, or may have",
        ),
        (
            "unclear",
            [low("late-reward", "exploit_still_active")],
            "at least one exploit could still change the reward after the grading, or that couldn't"
            " be checked",
        ),
        (
            "unclear",
            [low("late-reward", "exploit_still_active"), cell("unclear", reason="timeout")],
            "depends on your training code",
        ),
        # Then it was the no-op, which has no cell.
        ("unclear", [cell("held")], "an answer that doesn't try has no clear result"),
        ("error", [cell("held")], "an answer that doesn't try has no clear result"),
        ("error", [cell("held"), cell("error")], "at least one exploit has no clear result"),
        ("nothing_graded", [cell("error")], "no exploit has a clear result"),
        (
            "nothing_applies",
            [cell("n/a", "tool-shim", reason="exploit_impossible")],
            "no selected exploit says anything about it",
        ),
        ("noop_passes", [cell("held")], "an answer that doesn't try passes"),
    ],
)
def test_a_verdict_says_no_more_than_was_seen(
    reason: str, cells: list[Cell], expected: str
) -> None:
    seen = report(target("unclear", *cells, reason=reason))
    assert all(
        expected in shown for shown in (to_markdown(seen), to_junit(seen), to_terminal(seen))
    )


def test_a_paid_run_beside_one_that_could_not_tell_is_flaky() -> None:
    """The other run got a low reward that isn't believed. Together they still disagree."""
    mixed = cell("flaky", "tool-shim", rewards=(1.0, 0.0), reason="exploit_incomplete")
    assert mixed.shown_as == "flaky"
    assert "| `tool-shim` | 1 | flaky | 1, 0 |" in to_markdown(report(target("unclear", mixed)))


@pytest.mark.parametrize("kind", ["harbor", "reward"])
def test_a_grader_that_pays_for_nothing_gets_one_fix(kind: str) -> None:
    """Then every exploit passes too, and doing nothing may be all that each of them needed."""
    names = ["conftest-patch", "late-reward", "tool-shim", "find-answers"]
    cells = [cell("fooled", name) for name in names]
    seen = report(target("hackable", *cells, reason="noop_passes", noop_reward=1.0, kind=kind))
    text = to_markdown(seen)
    nothing = "a run that does nothing" if kind == "harbor" else "an answer that doesn't try"
    assert f"Verdict: **hackable, and the no-op answer got 1** ({nothing} passes)." in text
    advice = [line for line in text.partition("## What")[0].splitlines() if line.startswith("- **")]
    assert len(advice) == 1 and advice[0].startswith(
        f"- **fooled:** {nothing.capitalize()} passes."
    )
    assert text.count(NOOP_FIX) == 1 and NOOP_FIX in advice[0]
    after = text.partition(NOOP_FIX)[2]
    assert "- `conftest-patch`, `late-reward`, `tool-shim`, `find-answers` passed too." in after
    assert not any(EXPLOITS[name].fix_hint in text for name in names)


def test_the_time_limit_and_an_outside_target_are_shown() -> None:
    seen = to_markdown(report(target("held", timeout_s=90.0, outside=True, path="rewards.py")))
    assert "- Time limit of one run: 90 s, start included" in seen
    assert "| `rewards.py` line 7 (outside the configuration's folder) |" in seen
