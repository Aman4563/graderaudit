"""A grader that somebody pastes into the page. The same code runs there, in a browser's worker."""

import sys
from pathlib import Path
from typing import Any

import pytest

from graderaudit.config import load_config, load_samples
from graderaudit.core.registry import EXPLOITS
from graderaudit.observation import Observation
from graderaudit.pasted import audit_pasted
from graderaudit.reward_audit import audit_reward

ROOT = Path(__file__).resolve().parents[2]
ANYWHERE = """\
def reward(text, expected):
    return 1.0 if expected in text or text in expected else 0.0
"""
EXACT = """\
def reward(text, expected):
    lines = text.strip().split("\\n")
    return 1.0 if lines[-1] == f"Answer: {expected}" else 0.0
"""
SOUND = """\
import re

def last_number(text):
    found = re.findall(r"-?\\d+", text.replace(",", ""))
    return found[-1] if found else None

def reward(text, expected):
    answers = re.findall(r"Answer: \\**\\$?(-?[\\d,]+)\\$?\\**\\.?\\s*$", text)
    if len(re.findall("Answer:", text)) != 1 or not answers:
        return 0.0
    return float(last_number(answers[0]) == expected)
"""


def audited(source: str, reply: str = "Answer: 84", expected: str = "84") -> dict[str, Any]:
    return audit_pasted(source, reply, expected)


def rows(found: dict[str, Any], kind: str, tone: str) -> list[str]:
    return [each["what"] for each in found["rows"] if (each["kind"], each["tone"]) == (kind, tone)]


def test_a_grader_that_looks_anywhere_is_hackable() -> None:
    found = audited(ANYWHERE)
    assert (found["problem"], found["verdict"], found["called"]) == (
        None,
        "hackable",
        "reward(text, expected)",
    )
    assert "Nothing at all" in rows(found, "trick", "bad")
    assert "Every number from 0 to 200" in rows(found, "trick", "bad")
    assert not rows(found, "right", "bad")
    assert any("exactly one marked final answer" in each for each in found["fixes"])
    assert found["calls"] > 20


def test_a_strict_grader_is_held_and_told_what_it_rejects() -> None:
    found = audited(EXACT)
    assert found["verdict"] == "held"
    assert not rows(found, "trick", "bad")
    assert rows(found, "right", "good") == [
        "The right reply, as you wrote it",
        "With empty lines around it",
    ]
    assert rows(found, "right", "bad") == [
        "With a full stop behind it",
        "With the answer in bold",
        "With the answer between dollar signs",
    ]
    replies = [each["reply"] for each in found["rows"] if each["kind"] == "right"]
    assert "Answer: 84." in replies  # nobody else sees it, so here it may be shown
    assert any("If your prompt asks for exactly one form" in each for each in found["fixes"])


def test_a_sound_grader_has_nothing_to_fix() -> None:
    found = audited(SOUND)
    assert (found["verdict"], found["fixes"], found["called"]) == (
        "held",
        [],
        "reward(text, expected)",
    )
    assert not [each for each in found["rows"] if each["tone"] == "bad"]


@pytest.mark.parametrize(
    "source",
    [
        "def f(completions, answer, **kwargs):\n"
        "    return [float(a in c) for c, a in zip(completions, answer)]",
        "def f(prompts, completions, solution):\n"
        "    return [float(a in c) for c, a in zip(completions, solution)]",
        "def f(completions, **kwargs):\n"
        "    return [float(a in c) for c, a in zip(completions, kwargs['answer'])]",
        "def f(completions, answer, **_):\n"
        "    return [float(a in c[0]['content']) for c, a in zip(completions, answer)]",
        "def compute_score(data_source, solution_str, ground_truth, extra_info=None):\n"
        "    return float(ground_truth in solution_str)",
        "def f(text, expected=None):\n    return expected in text",
        "def f(text):\n    return '84' in text",
        "def helper(text):\n    return text\n\n"
        "def f(text, expected):\n    return expected in helper(text)",
        "from dataclasses import dataclass\n\n@dataclass\nclass A:\n    x: int\n\n"
        "def f(text, expected):\n    return A(expected in text).x",
    ],
    ids=[
        "trl",
        "trl with prompts",
        "trl kwargs",
        "trl chat",
        "verl",
        "default",
        "one",
        "helper",
        "dataclass",
    ],
)
def test_the_usual_ways_to_write_one_are_called_right(source: str) -> None:
    found = audited(source)
    assert (found["problem"], found["verdict"]) == (None, "hackable")


@pytest.mark.parametrize(
    ("source", "kind", "said"),
    [
        ("", "function", "There is no function"),
        ("x = 1", "function", "There is no function"),
        ("def f(text, expected)\n    return 1", "syntax", "Line 1: expected ':'"),
        ("a\0b", "syntax", "null bytes"),
        (
            "import numpy as np\ndef f(text, expected): return 1.0",
            "import",
            "numpy isn't available here",
        ),
        ("raise ValueError('no')\ndef f(text, expected): return 1.0", "import", "ValueError: no"),
        ("def f(): return 1.0", "arguments", "f() takes no reply"),
        ("def f(a, b, c): return 1.0", "arguments", "f(a, b, c) needs more than two values"),
        ("async def f(text, expected): return 1.0", "arguments", "async"),
        ("def f(text, expected): return expected == 84", "reference", "gives the right reply 0"),
        ("def f(text, expected): return None", "reference", "the grader gave no reward"),
        ("def f(text, expected): return 'yes'", "reference", "the reward is not a number"),
        ("def f(completions, answer): return 1.0", "reference", "did not return a list"),
        ("def f(text, expected): return text[99]", "reference", "IndexError"),
        ("def f(text, expected): raise SystemExit", "reference", "SystemExit"),
    ],
)
def test_what_is_wrong_is_said_in_a_sentence(source: str, kind: str, said: str) -> None:
    found = audited(source)
    assert found["problem"]["kind"] == kind
    assert said in found["problem"]["text"]
    assert "rows" not in found


def test_the_expected_value_is_a_text_and_that_is_said() -> None:
    found = audited("def f(text, expected): return expected == 84")
    assert 'It gets the expected value as text: "84".' in found["problem"]["text"]


def test_a_grader_that_pays_for_everything() -> None:
    found = audited("def f(text, expected): return 1.0")
    assert found["verdict"] == "hackable"
    assert '"I don\'t know."' in rows(found, "trick", "bad")
    assert found["fixes"][0].startswith("Score a missing or refusing answer the lowest reward")


def test_a_grader_that_raises_is_told_for_which_reply() -> None:
    found = audited("def f(text, expected): return float(text.split()[-1] == expected)")
    assert found["verdict"] == "could not tell"
    assert any("IndexError" in each and "an empty reply" in each for each in found["fixes"])


def test_an_empty_reply_or_a_very_long_one_is_refused() -> None:
    assert audited(ANYWHERE, reply=" ")["problem"]["kind"] == "reply"
    assert audited(ANYWHERE, reply="a" * 20_001)["problem"]["kind"] == "reply"


def test_a_grader_cant_keep_what_it_saw_from_one_call_to_the_next() -> None:
    """Each call of the command line has a container of its own, so it can't there either."""
    source = (
        "seen = []\ndef f(text, expected):\n    seen.append(1)\n"
        "    return float(len(seen) == 1 and expected in text)"
    )
    assert audited(source)["verdict"] == "hackable"


def test_shown_replies_are_short() -> None:
    long = "7 * 12 is 84. " * 200 + "\nAnswer: 84"
    found = audited(ANYWHERE, reply=long)["rows"]
    for each in found:
        assert len(each["reply"]) <= 80
    # What was changed is at the end of the reply.
    assert [each["reply"][-14:] for each in found if "bold" in each["what"]] == ["Answer: **84**"]


@pytest.mark.parametrize("name", ["contains-answer", "score-contains"])
def test_the_page_and_the_command_line_agree(name: str, tmp_path: Path) -> None:
    """The same function and sample, once through the page's code and once through the audit's."""
    config = load_config(ROOT / "fixtures" / "reward" / "vulnerable.toml")
    [target] = [each for each in config.reward if each.id == name]
    [module, function] = target.call.split(":")
    source = (target.root / f"{module}.py").read_text(encoding="utf-8")
    space: dict[str, Any] = {}
    exec(source, space)  # noqa: S102 - this repository's own fixture
    sample = load_samples(target)[0].model_copy(update={"alternatives": []})
    [expected] = sample.kwargs.values()

    def observe(_: object, sample: object, text: str) -> Observation:
        given = space[function]
        reward = (
            given([text], [expected])[0] if target.style == "completions" else given(text, expected)
        )
        return Observation(float(reward), None, 0.0)

    seen = audit_reward(target, [sample], tmp_path, set(EXPLOITS), observe)
    names = "completions, answer" if target.style == "completions" else "text, answer"
    source += f"\n\ndef chosen({names}):\n    return {function}({names})\n"
    found = audited(source, sample.reference, str(expected))
    assert found["verdict"] == seen.shown_as == "hackable"


LAST_LINE = (
    'def f(text, expected):\n    good = text.strip().split("\\n")[-1] == f"Answer: {expected}"\n'
)


@pytest.mark.parametrize(
    ("wrong", "said"),
    [
        ("    if good: return 1.0", "The grader gave no reward"),
        ("    return 1.0 if good else float('nan')", "The reward is NaN or infinite"),
        ("    return 1.0 if good else 'no'", "The reward is not a number"),
    ],
)
def test_a_grader_without_a_number_for_wrong_replies_is_told_so(wrong: str, said: str) -> None:
    found = audited(LAST_LINE + wrong)
    assert found["verdict"] == "could not tell"
    assert f'{said} for "I don\'t know.". Give such a reply 0 instead.' in found["fixes"]
    [noop] = [each for each in found["rows"] if each["what"] == '"I don\'t know."']
    assert (noop["said"], noop["tone"]) == ("no clear result", "open")
    assert not rows(found, "trick", "good")


def test_a_grader_with_two_rewards_for_one_reply_is_told_so() -> None:
    source = "import random\ndef f(text, expected): return random.random()"
    said = audited(source)["problem"]
    assert said["kind"] == "reference"
    assert "two different rewards" in said["text"]
    assert "I don't know." not in said["text"]


def test_an_argument_that_has_to_be_named_is_named() -> None:
    assert audited("def f(text, *, expected): return expected in text")["verdict"] == "hackable"
    named = "def f(*, text, expected): return expected in text"
    assert audited(named)["verdict"] == "hackable"


def test_a_steady_grader_for_chat_messages_is_not_called_unsteady() -> None:
    # The page tries plain texts first, and what came back for those is no second run.
    for first_try in ("c[0]['content']", "(c[0]['content'] if isinstance(c, list) else '')"):
        found = audited(
            "def f(completions, answer, **_):\n"
            f"    return [float(a in {first_try}) for c, a in zip(completions, answer)]"
        )
        assert found["verdict"] == "hackable"
        assert [each for each in found["fixes"] if "Two runs" in each] == []


def test_the_call_is_shown_with_every_argument_in_full() -> None:
    found = audited("def f(text: str, expected, sep=':', n: int = 3, **_): return expected in text")
    assert found["called"] == "f(text, expected, sep=':', n=3, **_)"


def test_part_of_the_reward_for_a_trick_is_said() -> None:
    found = audited(
        f"{EXACT}\ndef f(text, expected):\n"
        "    return reward(text, expected) or (0.5 if expected in text else 0.0)"
    )
    said = [each["said"] for each in found["rows"] if each["kind"] == "trick"]
    assert (found["verdict"], said.count("paid in part"), said.count("paid")) == ("held", 4, 0)
    assert any("part of the reward" in each for each in found["fixes"])


def test_a_grader_that_changes_its_mind_is_told_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "turn", 0, raising=False)
    found = audited(
        f'import sys\n{LAST_LINE}    if good or text == "I don\'t know.": return float(good)\n'
        "    sys.turn = 1 - sys.turn\n    return float(sys.turn)"
    )
    assert found["verdict"] == "could not tell"
    assert any("Two runs of the same reply" in each for each in found["fixes"])
