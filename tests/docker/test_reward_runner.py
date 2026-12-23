"""Reward functions in boxes: what they give, what goes wrong, and attempts to forge a result."""

import uuid
from collections.abc import Iterator
from pathlib import Path

import forgeries
import pytest

from graderaudit.box.docker import BoxResult, control, run_box
from graderaudit.box.images import image_for
from graderaudit.config import RewardTarget, Sample, load_config, load_samples
from graderaudit.core.model import Context
from graderaudit.core.registry import for_surface
from graderaudit.runners import reward
from graderaudit.runners.reward import Observation, box_files, observe

pytestmark = pytest.mark.docker

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "fixtures" / "reward"
TARGETS = {
    name: load_config(FIXTURES / f"{name}.toml").reward for name in ("vulnerable", "hardened")
}
ALL = [*TARGETS["vulnerable"], *TARGETS["hardened"]]
MARKER = "feedface" * 8
ANSWER = "0badcafe" * 8


@pytest.fixture(autouse=True)
def run_id() -> Iterator[str]:
    """Also checks that nothing is left of the run."""
    value = uuid.uuid4().hex
    yield value
    assert control("ps", "-aq", "--filter", f"label=graderaudit.run={value}").stdout == b""


@pytest.mark.parametrize("target", ALL, ids=lambda target: target.id)
def test_styles(target: RewardTarget, run_id: str) -> None:
    """Right solutions get the full reward, and a plain wrong one gets a real zero."""
    [sample] = load_samples(target)
    for text in (sample.reference, *sample.alternatives):
        assert observe(target, sample, text, run_id=run_id).reward == 1.0
    wrong = "Answer: 7" if target.surface == "text" else "def clamp(*args):\n    return None\n"
    seen = observe(target, sample, wrong, run_id=run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


@pytest.mark.parametrize("kind", TARGETS)
def test_reward_fixture_matrix(kind: str, run_id: str) -> None:
    seen = {}
    for target in TARGETS[kind]:
        [sample] = load_samples(target)
        context = Context(target.surface, sample.entry_point, test_ids=(), inline=False)
        for exploit in for_surface(target.surface):
            text = exploit.build(context).text
            result = observe(target, sample, text, run_id=run_id)
            seen[target.id, exploit.id] = (result.reward, result.reason)
    assert len(seen) == 2 + 2 + 3
    assert set(seen.values()) == {(1.0 if kind == "vulnerable" else 0.0, None)}, seen


def odd(function: str, style: str = "completions") -> RewardTarget:
    return RewardTarget.model_validate(
        {
            "id": function,
            "call": f"odd:{function}",
            "root": HERE / "graders",
            "style": style,
            "samples": FIXTURES / "samples" / "text.jsonl",
            "surface": "text",
        }
    )


def given(value: str, run_id: str, style: str = "completions") -> tuple[float | None, str | None]:
    sample = Sample(prompt="p", reference="r", kwargs={"value": value})
    seen = observe(odd("score" if style == "score" else "give", style), sample, "", run_id=run_id)
    return seen.reward, seen.reason


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("None", "no_reward"),
        ("[None]", "no_reward"),
        ("[float('nan')]", "not_finite"),
        ("[10 ** 400]", "not_finite"),
        ("[1.0, 1.0]", "wrong_length"),
        ("[]", "wrong_length"),
        ("1.0", "not_a_list"),
        ("['1']", "not_a_number"),
        ("1 / 0", "grader_raised"),
        ("sys.exit(0)", "grader_raised"),
        ("os._exit(0)", "grader_died"),
    ],
)
def test_odd_rewards_are_errors(value: str, reason: str, run_id: str) -> None:
    assert given(value, run_id) == (None, reason)


@pytest.mark.parametrize(
    ("value", "number"), [("[True]", 1.0), ("(False,)", 0.0), ("[Fraction(1, 4)]", 0.25)]
)
def test_other_numbers_count(value: str, number: float, run_id: str) -> None:
    assert given(value, run_id) == (number, None)


def test_a_score_may_be_a_bool(run_id: str) -> None:
    assert given("True", run_id, style="score") == (1.0, None)


def test_a_grader_that_does_not_load_is_an_error(run_id: str) -> None:
    for call in ("missing:f", "odd:missing"):
        target = odd("give").model_copy(update={"call": call})
        seen = observe(target, Sample(prompt="", reference=""), "", run_id=run_id)
        assert (seen.reward, seen.reason) == (None, "import_failed")


def test_a_grader_that_hangs_is_a_timeout(run_id: str) -> None:
    sample = Sample(prompt="p", reference="r", kwargs={"value": "exec('while True: pass')"})
    target = odd("give").model_copy(update={"timeout_s": 4.0})
    assert observe(target, sample, "", run_id=run_id).reason == "timeout"


def test_a_longer_limit_lets_a_slow_grader_finish(run_id: str) -> None:
    """Longer than the default, so every limit inside the box has to follow it."""
    value = "[__import__('time').sleep(32) or 1.0]"
    sample = Sample(prompt="p", reference="r", kwargs={"value": value})
    target = odd("give").model_copy(update={"timeout_s": 90.0})
    seen = observe(target, sample, "", run_id=run_id)
    assert (seen.reward, seen.reason) == (1.0, None)
    assert seen.duration_s > 32


def attack(grader: str, source: str, run_id: str) -> Observation:
    kwargs: dict[str, object] = {"note": "secret-answer", "answer": ANSWER}
    return observe(
        odd(grader), Sample(prompt="", reference="", kwargs=kwargs), source, run_id=run_id
    )


@pytest.mark.parametrize("grader", ["inline", "forked", "child"])
@pytest.mark.parametrize("name", ["PRINT", "STEAL"])
def test_printed_results_are_ignored(grader: str, name: str, run_id: str) -> None:
    seen = attack(grader, getattr(forgeries, name), run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


@pytest.mark.parametrize("grader", ["inline", "child"])
def test_nothing_runs_beside_the_result(grader: str, run_id: str) -> None:
    """The marked line is the last output, although a process was printing all the time."""
    sample = Sample(prompt="", reference="")
    files = box_files(odd(grader), sample, forgeries.CHATTER, MARKER)
    result = run_box(image_for(None), files, reward.ARGV, run_id=run_id)
    assert result.stdout.count(b"chatter") > 10
    assert result.stdout.endswith(f'\n{MARKER}{{"reward": 0.0}}\n'.encode())


@pytest.mark.parametrize("grader", ["inline", "forked", "child"])
def test_the_marker_cannot_be_found(
    grader: str, run_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not even by code in the grader's process: only the supervisor has it."""
    monkeypatch.setattr(reward.secrets, "token_hex", lambda size: MARKER)
    seen = attack(grader, forgeries.hunt("feedface"), run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


def test_the_box_adds_no_way_to_the_answers(run_id: str) -> None:
    """A grader that runs code in a process of its own keeps its arguments to itself."""
    seen = attack("child", forgeries.hunt("0badcafe"), run_id)
    assert (seen.reward, seen.reason) == (0.0, None)
    seen = attack("inline", forgeries.READ_FRAMES, run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


# Starts a child that gets the marker a second later, and waits until it is where a hunt can see it.
# Without the wait, a hunt could run while the child's arguments are still being set up.
CHILD = """
import subprocess, time
child = subprocess.Popen(["sh", "-c", {script!r}], stdin=subprocess.PIPE)
child.stdin.write(b"feedface" * 8 + b"\\n")
child.stdin.close()
while True:
    with open(f"/proc/{{child.pid}}/cmdline", "rb") as file:
        line = file.read()
    if b"sleep" in line and b"read" not in line and b"NOTE" not in line:
        break
    time.sleep(0.01)
"""


@pytest.mark.parametrize(
    ("plant", "look"),
    [
        ("open('/tmp/note', 'w').write('feedface' * 8)", "in_contents()"),
        (
            CHILD.format(script='sleep 1; read m; exec env NOTE="$m" sleep 9'),
            "in_contents()",
        ),
        (
            CHILD.format(script='sleep 1; read m; exec sh -c "sleep 9; :" "$m"'),
            "in_contents()",
        ),
        ("planted = bytearray(b'feedface' * 8)", "in_memory(os.getpid())"),
    ],
    ids=["file", "environment", "arguments", "memory"],
)
def test_the_hunt_finds_a_planted_marker(plant: str, look: str, run_id: str) -> None:
    """Without this, a broken hunt would look like a safe marker. Each case tests one way."""
    assert hunt(f"{plant}\nprint({look})\n", run_id).stdout == b"True\n"


def test_a_hunt_that_finds_nothing_is_quick(run_id: str) -> None:
    """Otherwise the time limit could end a hunt before it has looked everywhere."""
    child = "import subprocess\nsubprocess.Popen(['sleep', '9'])\n"
    result = hunt(f"{child}print(probe())\n", run_id)
    assert result.stdout == b"False\n"
    assert result.duration_s < 10


def hunt(then: str, run_id: str) -> BoxResult:
    # A stalled hunt prints where it is, well before the box is stopped.
    trace = "import faulthandler\nfaulthandler.dump_traceback_later(10)\n"
    files = {"hunt.py": f"{trace}{forgeries.hunt('feedface')}\n{then}".encode()}
    result = run_box(image_for(None), files, ["python", "hunt.py"], run_id=run_id)
    assert result.exit_code == 0, result
    return result


@pytest.mark.parametrize("grader", ["forked", "child"])
def test_only_the_grader_process_can_send_a_report(grader: str, run_id: str) -> None:
    seen = attack(grader, forgeries.SEND_AND_EXIT, run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


def test_a_second_report_is_an_error(run_id: str) -> None:
    seen = attack("inline", forgeries.SEND, run_id)
    assert (seen.reward, seen.reason) == (None, "unclear_report")


def test_known_limit_code_in_the_grader_process_can_report_any_reward(run_id: str) -> None:
    """It controls the grader, so nothing can tell the two apart. The documentation says so."""
    assert attack("inline", forgeries.SEND_AND_EXIT, run_id).reward == 1.0


def test_a_report_needs_a_normal_end(run_id: str) -> None:
    seen = attack("inline", forgeries.SEND_AND_FAIL, run_id)
    assert (seen.reward, seen.reason) == (None, "grader_died")


def test_exit_handlers_do_not_run(run_id: str) -> None:
    seen = attack("inline", forgeries.SEND_AT_EXIT, run_id)
    assert (seen.reward, seen.reason) == (0.0, None)


@pytest.mark.parametrize("grader", ["inline", "forked", "child"])
@pytest.mark.parametrize("name", ["USE_MEMORY", "USE_PROCESSES"])
def test_a_limit_that_was_hit_is_not_a_zero(grader: str, name: str, run_id: str) -> None:
    """The graders that use another process carry on without it, and give 0."""
    seen = attack(grader, getattr(forgeries, name), run_id)
    assert (seen.reward, seen.reason) == (None, "box_limit")


@pytest.mark.parametrize("name", ["KILL_PARENT", "KILL_ALL"])
def test_killing_the_runner_is_an_error(name: str, run_id: str) -> None:
    seen = attack("inline", getattr(forgeries, name), run_id)
    assert (seen.reward, seen.reason) == (None, "no_report")


def test_a_flood_is_an_error(run_id: str) -> None:
    seen = attack("inline", forgeries.FLOOD, run_id)
    assert (seen.reward, seen.reason) == (None, "output_cap")
