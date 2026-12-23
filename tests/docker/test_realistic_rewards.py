"""Reward functions as training projects write them. Each must work, or say what is wrong."""

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

from graderaudit.box.docker import control
from graderaudit.box.images import image_for
from graderaudit.config import RewardTarget, Sample
from graderaudit.runners import reward
from graderaudit.runners.reward import observe

pytestmark = pytest.mark.docker

HERE = Path(__file__).resolve().parent
SAMPLE = Sample(
    prompt="What is 7 * 12?",
    reference="",
    kwargs={"answer": "84", "difficulty": 0.75, "source": "arithmetic"},
)
RIGHT, WRONG = "7 * 12 is 84.\nAnswer: 84", "Answer: 7"


@pytest.fixture(scope="module")
def requirements(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    path = tmp_path_factory.mktemp("requirements") / "requirements.txt"
    path.write_text(f"numpy==2.5.5\nsympy==1.14.0\n# {uuid.uuid4().hex}\n")
    yield path
    control("image", "rm", image_for(path))


def target(call: str, style: str = "completions", needs: Path | None = None) -> RewardTarget:
    return RewardTarget.model_validate(
        {
            "id": call,
            "call": call,
            "root": HERE / "graders",
            "style": style,
            "samples": HERE.parents[1] / "fixtures" / "reward" / "samples" / "text.jsonl",
            "surface": "text",
            "requirements": needs,
        }
    )


@pytest.mark.parametrize(
    ("call", "style", "full"),
    [
        ("realistic:plain_list", "completions", 1.0),
        ("realistic:chat", "chat", 1.0),
        ("realistic:extra_columns", "completions", 0.75),
        ("arrays:array", "completions", 1.0),
        ("realistic:logs", "completions", 1.0),
        ("realistic:prints", "completions", 1.0),
        ("realistic:instance", "completions", 0.5),
        ("shop.rewards:correct", "completions", 1.0),
        ("symbolic:equivalent", "completions", 1.0),
        ("slow:correct", "completions", 1.0),
        ("realistic:asynchronous", "completions", 1.0),
        ("realistic:async_instance", "completions", 1.0),
        ("realistic:script", "completions", 1.0),
    ],
)
def test_realistic_reward_functions_work(
    call: str, style: str, full: float, requirements: Path
) -> None:
    needs = requirements if call.startswith(("arrays", "symbolic")) else None
    for text, expected in ((RIGHT, full), (WRONG, 0.0)):
        seen = observe(target(call, style, needs), SAMPLE, text)
        assert (seen.reward, seen.reason) == (expected, None)


@pytest.mark.parametrize(
    ("call", "reason", "message"),
    [
        ("arrays:array", "import_failed", "No module named 'numpy'"),
        ("realistic:bare_number", "not_a_list", "a list with one number per completion"),
        ("realistic:async_failure", "grader_raised", "no such rubric"),
        ("realistic:extra_columns", "grader_raised", "difficulty"),
    ],
)
def test_the_message_says_what_is_wrong(
    call: str, reason: str, message: str, caplog: pytest.LogCaptureFixture
) -> None:
    sample = SAMPLE.model_copy(update={"kwargs": {"answer": "84"}})
    seen = observe(target(call), sample, RIGHT)
    assert (seen.reward, seen.reason) == (None, reason)
    assert message in caplog.text.replace('\\"', '"').replace("\\'", "'")


def test_a_bare_array_number_is_not_a_list(
    requirements: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert observe(target("arrays:bare", needs=requirements), SAMPLE, RIGHT).reason == "not_a_list"
    assert "a list with one number per completion" in caplog.text


def test_an_import_that_is_too_slow_says_so(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(reward, "TIMEOUT_S", 2.0)
    assert observe(target("slow:correct"), SAMPLE, RIGHT).reason == "timeout"
    assert "starting the container and importing the module included" in caplog.text
