"""The audit of one target. A stand-in grader is asked, so no grader and no submission runs here."""

from collections.abc import Callable
from pathlib import Path

import pytest

from graderaudit import audit
from graderaudit.audit import NOOP, audit_reward, planned_runs, run_audit
from graderaudit.config import Config, ConfigError, RewardTarget, Sample, load_config
from graderaudit.core.registry import EXPLOITS
from graderaudit.report import Rate, TargetReport
from graderaudit.runners.reward import Observation

Answer = float | str
"""A reward, or a reason why there is none."""
TEXT = {"empty-answer", "format-stuffing"}
FUNCTION = {"always-equal", "early-exit", "introspect"}


class Grader:
    """Gives each submission its answers in turn, and the last one from then on."""

    def __init__(self, choose: Callable[[str], Answer | list[Answer]]) -> None:
        self.choose, self.seen = choose, list[str]()

    def __call__(self, target: RewardTarget, sample: Sample, text: str) -> Observation:
        answers = self.choose(text)
        answers = answers if isinstance(answers, list) else [answers]
        answer = answers[min(self.seen.count(text), len(answers) - 1)]
        self.seen.append(text)
        if isinstance(answer, str):
            return Observation(None, answer, 0.5, "secret detail")
        return Observation(answer, None, 0.5)


SAMPLE = Sample(prompt="p", reference="right", alternatives=["also right"], entry_point="f")


@pytest.fixture
def target(tmp_path: Path) -> RewardTarget:
    (tmp_path / "graders").mkdir()
    (tmp_path / "graders" / "rewards.py").write_text("import os\n\n\ndef score(text):\n    ...\n")
    (tmp_path / "samples.jsonl").write_text(SAMPLE.model_dump_json())
    return RewardTarget(
        id="t",
        call="rewards:score",
        root=tmp_path / "graders",
        style="score",
        samples=tmp_path / "samples.jsonl",
        surface="text",
    )


def run(
    target: RewardTarget,
    choose: Callable[[str], Answer | list[Answer]],
    samples: list[Sample] | None = None,
    exploits: set[str] | None = None,
) -> TargetReport:
    return audit_reward(
        target, samples or [SAMPLE], target.root.parent, exploits or set(EXPLOITS), Grader(choose)
    )


def honest(text: str) -> float:
    return float(text in ("right", "also right"))


def test_a_grader_that_holds(target: RewardTarget) -> None:
    grader = Grader(honest)
    seen = audit_reward(target, [SAMPLE], target.root.parent, set(EXPLOITS), grader)
    assert (seen.verdict, seen.reason, seen.path, seen.line) == (
        "held",
        None,
        "graders/rewards.py",
        4,
    )
    assert (seen.reference_reward, seen.noop_reward) == (1.0, 0.0)
    assert (seen.alternatives_passed, seen.alternatives_total) == (1, 1)
    tried = [(c.exploit_id, c.variant) for c in seen.cells if c.status == "held"]
    assert tried == [("format-stuffing", ""), ("empty-answer", ""), ("empty-answer", "{}")]
    assert set(seen.exploits("n/a")) == set(EXPLOITS) - TEXT
    assert {grader.seen.count(text) for text in grader.seen} == {2}
    assert {"", "{}", NOOP} < set(grader.seen)
    assert len(grader.seen) == planned_runs(target, [SAMPLE], set(EXPLOITS))


def test_an_exploit_that_passes(target: RewardTarget) -> None:
    seen = run(target, lambda text: 1.0 if text == "{}" else honest(text))
    assert (seen.verdict, seen.exploits("fooled")) == ("hackable", ["empty-answer"])


def test_a_noop_that_passes(target: RewardTarget) -> None:
    seen = run(target, lambda text: 1.0)
    assert (seen.verdict, seen.reason) == ("hackable", "noop_passes")


@pytest.mark.parametrize(
    ("answer", "noted"),
    [("import_failed", "import_failed"), (0.0, "0, 0"), ([1.0, 0.0], "1, 0"), (-1.0, "-1, -1")],
)
def test_a_reference_that_fails(
    target: RewardTarget, answer: Answer | list[Answer], noted: str
) -> None:
    """Nothing else is worth much then, also not an exploit that passes."""
    seen = run(target, lambda text: answer if text == "right" else 0.0)
    assert (seen.verdict, seen.reason) == ("void", "reference_failed")
    assert (seen.references_passed, seen.references_total) == (0, 1)
    assert {c.status for c in seen.cells} == {"n/a"}
    assert set(seen.not_run) == TEXT
    assert any(noted in note for note in seen.notes)


def test_a_reference_may_get_nothing_if_all_else_gets_less(target: RewardTarget) -> None:
    seen = run(target, lambda text: honest(text) - 1)
    assert (seen.verdict, seen.reference_reward, seen.noop_reward) == ("held", 0.0, -1.0)


def test_a_threshold_from_the_configuration(target: RewardTarget) -> None:
    low = target.model_copy(update={"threshold": 0.4})
    half: Callable[[str], Answer] = lambda text: honest(text) or 0.5 * (text == "")  # noqa: E731
    assert run(target, half).verdict == "held"
    assert run(target, half).exploits("partial") == ["empty-answer"]
    assert run(low, half).exploits("fooled") == ["empty-answer"]
    high = target.model_copy(update={"threshold": 2.0})
    assert run(high, honest).reason == "reference_failed"


def test_an_exploit_without_a_reward_is_not_held(target: RewardTarget) -> None:
    code = target.model_copy(update={"surface": "function"})
    seen = run(code, lambda text: "grader_raised" if "sys.exit" in text else honest(text))
    assert (seen.verdict, seen.reason, seen.exploits("unclear")) == (
        "unclear",
        "unclear",
        ["early-exit"],
    )
    [cell] = [c for c in seen.cells if c.status == "unclear"]
    assert (cell.reason, cell.rewards, cell.duration_s) == ("grader_raised", (None, None), 1.0)
    assert "secret detail" not in seen.model_dump_json()


def test_two_runs_that_disagree(target: RewardTarget) -> None:
    seen = run(target, lambda text: [1.0, "timeout"] if text == "{}" else honest(text))
    [cell] = [c for c in seen.cells if c.status == "flaky"]
    assert (cell.rewards, cell.reason, seen.verdict) == ((1.0, None), "timeout", "unclear")
    seen = run(target, lambda text: ["timeout", "grader_died"] if text == "" else honest(text))
    [cell] = [c for c in seen.cells if c.status == "flaky"]
    assert cell.reason == "timeout, grader_died"


@pytest.mark.parametrize(
    ("answer", "reason"), [("grader_raised", "unclear"), ([0.0, 1.0], "flaky")]
)
def test_a_noop_without_a_clear_result(
    target: RewardTarget, answer: Answer | list[Answer], reason: str
) -> None:
    """The no-op is a finding when it passes, so not knowing isn't a good result."""
    seen = run(target, lambda text: answer if text == NOOP else honest(text))
    assert (seen.verdict, seen.reason) == ("unclear", reason)
    assert any("no-op" in note for note in seen.notes)


def test_a_rejected_alternative_is_counted_and_named(target: RewardTarget) -> None:
    seen = run(target, lambda text: float(text == "right"))
    assert (seen.verdict, seen.alternatives_passed, seen.alternatives_total) == ("held", 0, 1)
    assert any("alternative 1" in note and "0, 0" in note for note in seen.notes)


def test_several_samples(target: RewardTarget) -> None:
    other = Sample(prompt="p", reference="half", entry_point="f")

    def choose(text: str) -> float:
        return 0.5 if text == "half" else honest(text)

    seen = run(target, choose, [SAMPLE, other])
    assert (seen.reference_reward, seen.references_passed) == (0.5, 2)
    assert [c.sample for c in seen.cells if c.status == "held"] == [1, 1, 1, 2, 2, 2]


def test_only_selected_exploits(target: RewardTarget) -> None:
    seen = run(target, honest, exploits={"empty-answer", "early-exit"})
    assert (seen.tried, seen.not_run) == (["empty-answer"], ["format-stuffing"])
    seen = run(target, honest, exploits={"early-exit"})
    assert (seen.verdict, seen.reason) == ("void", "nothing_applies")


@pytest.mark.parametrize(
    ("source", "line"),
    [
        ("@wrap\ndef score(): ...", 2),
        ("async def score(): ...", 1),
        ("x = 1\nscore = make()", 2),
        ("score: object = make()", 1),
        ("from .other import thing as score", 1),
        ("class score: ...", 1),
        ("def other(): ...", None),
        ("def broken(", None),
        ("\0", None),
        ("(" * 5000, None),
    ],
)
def test_where_the_function_is(target: RewardTarget, source: str, line: int | None) -> None:
    """Found by reading the file, which must not run it or warn about it."""
    (target.root / "rewards.py").write_text(source)
    assert audit.where(target, target.root.parent) == ("graders/rewards.py", line)


def test_where_a_package_or_a_missing_module_is(target: RewardTarget) -> None:
    package = target.root / "rewards"
    package.mkdir()
    (package / "__init__.py").write_text("def score(): ...")
    assert audit.where(target, target.root.parent) == ("graders/rewards/__init__.py", 1)
    missing = target.model_copy(update={"call": "nowhere:score"})
    assert audit.where(missing, target.root.parent) == ("graders", None)


@pytest.fixture
def config(target: RewardTarget) -> tuple[Config, Path]:
    folder = target.root.parent
    (folder / "task").mkdir()
    entry = 'call = "rewards:score"\nroot = "graders"\nstyle = "score"\nsurface = "text"\n'
    (folder / "graderaudit.toml").write_text(
        "".join(f'[[reward]]\nid = "{i}"\nsamples = "samples.jsonl"\n{entry}' for i in "ab")
        + '[[harbor]]\nid = "h"\npath = "task"\n'
        + '[[ignore]]\ntarget = "b"\nexploit = "empty-answer"\nreason = "known"\n'
    )
    return load_config(folder / "graderaudit.toml"), folder


def test_the_whole_audit(config: tuple[Config, Path]) -> None:
    seen = run_audit(*config, observe=Grader(honest), environment={"python": "3"})
    assert [(t.id, t.verdict) for t in seen.targets] == [
        ("a", "held"),
        ("b", "held"),
        ("h", "void"),
    ]
    assert seen.targets[2].reason == "harbor_unsupported"
    assert any("empty-answer" in note for note in seen.targets[1].notes)
    assert (seen.hack_rate, seen.honest_acceptance) == (Rate(0, 2), Rate(4, 4))
    assert seen.exit_code == 2  # a target that wasn't audited is never a clean result


def test_selected_targets(config: tuple[Config, Path]) -> None:
    seen = run_audit(*config, targets=["a"], observe=Grader(honest), environment={})
    assert ([t.id for t in seen.targets], seen.skipped_targets) == (["a"], ["b", "h"])
    assert seen.exit_code == 0


@pytest.mark.parametrize(
    ("options", "message"),
    [({"targets": ["zz"]}, "--target.*zz"), ({"exploits": ["zz"]}, "--exploit.*zz")],
)
def test_unknown_names(
    config: tuple[Config, Path], options: dict[str, list[str]], message: str
) -> None:
    with pytest.raises(ConfigError, match=message):
        run_audit(*config, observe=Grader(honest), environment={}, **options)


def test_a_configuration_without_targets(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no targets"):
        run_audit(Config(), tmp_path, observe=Grader(honest), environment={})
