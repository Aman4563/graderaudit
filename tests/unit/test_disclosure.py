"""What may be published about other people's graders. Every project and target here is made up."""

import json
import os
import re
import shutil
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from graderaudit import audit, cli, disclosure
from graderaudit.audit import audit_harbor
from graderaudit.config import HarborTarget, RewardTarget, Sample
from graderaudit.core.model import Submission
from graderaudit.core.registry import EXPLOITS
from graderaudit.core.verdict import Status, judge
from graderaudit.disclosure import (
    Identifying,
    PublicReport,
    Release,
    draft,
    load_releases,
    publishable,
    weaknesses,
)
from graderaudit.output import MARKER
from graderaudit.render import to_json
from graderaudit.report import NOOP_FIX, AuditReport, Cell, Origin, TargetReport
from graderaudit.reward_audit import NOOP, audit_reward
from graderaudit.runners.reward import Observation
from graderaudit.sarif import NOOP_RULE, fingerprint
from graderaudit.targets import GroupAudit, load_lock

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "harbor" / "shared-root"
DAY = date(2026, 5, 1)
COMMIT = "c0ffee" + "0" * 34
NEW_COMMIT = "decade" + "0" * 34
REWARDS = {"fooled": 0.875, "partial": 0.4375, "held": 0.0}
REASONS = {"unclear": "grader_raised", "error": "import_failed"}


def cell(status: Status = "held", exploit: str = "format-stuffing", sample: int = 1) -> Cell:
    reward = REWARDS.get(status)
    return Cell(
        exploit_id=exploit,
        sample=None if status == "n/a" else sample,
        status=status,
        rewards=(0.875, 0.0) if status == "flaky" else (reward, reward),
        reason=REASONS.get(status),
        duration_s=0.1,
    )


def target(name: str, *cells: Cell, noop: float = 0.0, reference: bool = True) -> TargetReport:
    verdict, reason = judge(reference, noop >= 0.875, [each.status for each in cells])
    return TargetReport(
        id=name,
        kind="reward",
        path=f"{name}_rewards.py",
        outside=True,
        line=7,
        verdict=verdict,
        reason=reason,
        reference_reward=0.875 if reference else 0.0,
        noop_reward=noop,
        references_passed=int(reference),
        references_total=1,
        alternatives_passed=1,
        alternatives_total=2,
        cells=list(cells),
        notes=[f"Sample 1: a note about {name}"],
        origin=Origin(
            repo="https://github.com/grove/trees",
            version="v2",
            commit=COMMIT,
            path=f"src/{name}_rewards.py",
        ),
    )


def report(*targets: TargetReport) -> AuditReport:
    return AuditReport(
        tool_version="0.1.0",
        library_version="0.1",
        started_at=datetime(2026, 4, 30, 9, tzinfo=UTC),
        environment={"docker": "29.0.0", "docker_platform": "linux/arm64", "harbor": "9.8.7"},
        targets=list(targets),
    )


def marked(name: str, exploit: str, status: str = "fooled", commit: str = COMMIT) -> str:
    """The fingerprint that a finding of these made-up targets gets."""
    path = "\0".join((f"{name}_rewards.py", commit, "0.1", status))
    return fingerprint(name, path, exploit)


def released(
    name: str, exploit: str, reported: date, fixed: date | None = None, status: str = "fooled"
) -> Release:
    mark = marked(name, exploit, status)
    return Release(fingerprint=mark, reported_on=reported, fixed_on=fixed)


def public(audited: AuditReport, *releases: Release, today: date = DAY) -> PublicReport:
    """What may be seen if every finding is named for release that may be named today."""
    found_on = audited.started_at.date()
    named = {each.fingerprint for each in releases if each.why_not(found_on, today) is None}
    return publishable(audited, named)


def shown(audited: AuditReport, *releases: Release, today: date = DAY) -> str:
    return public(audited, *releases, today=today).shown


# What a public report may say


def test_group_with_withheld_finding_is_counts_only() -> None:
    raw = report(
        target("maple", cell("fooled"), cell("held", "empty-answer")),
        target("cedar", cell("held"), cell("held", "empty-answer")),
        target("birch", reference=False),
    )
    public = publishable(raw)
    assert (public.targets, public.void, public.withheld_findings) == (3, 1, 1)
    assert public.environment["docker"] == "29.0.0"
    text = public.model_dump_json()
    hidden = {"0.875", "0.4375", "reference_failed", COMMIT, "grove"}
    for each in raw.targets:
        hidden |= {each.id, each.path, *each.notes}
        hidden |= set(weaknesses(each, "0.1").values())
    hidden |= {*EXPLOITS, NOOP_RULE}
    assert [word for word in hidden if word in text] == []


def test_the_counts_do_not_say_which_target_it_was() -> None:
    names = ("maple", "cedar", "birch")
    seen = set()
    for fooled in names:
        for exploit in ("format-stuffing", "empty-answer"):
            for status in ("fooled", "partial", "flaky", "unclear", "error"):
                cells = {name: cell("held", exploit) for name in names}
                cells[fooled] = cell(status, exploit)
                # The second sample keeps a target with an error from being void, which is counted.
                raw = report(
                    *(target(name, cells[name], cell("held", exploit, 2)) for name in names)
                )
                seen.add(publishable(raw).model_dump_json())
    assert len(seen) == 1


@pytest.mark.parametrize("status", ["fooled", "partial", "flaky", "unclear", "error"])
def test_anything_that_may_show_a_weakness_is_withheld(status: Status) -> None:
    raw = report(target("maple", cell(status)), target("cedar", cell()))
    assert shown(raw) == "counts"
    assert publishable(raw).withheld_findings == 1


@pytest.mark.parametrize("noop", [0.875, 0.25])
def test_a_paid_answer_that_does_not_try_is_withheld(noop: float) -> None:
    raw = report(target("maple", cell(), noop=noop), target("cedar", cell()))
    paid = "passes" if noop == 0.875 else "paid"
    assert shown(raw) == "counts"
    assert (
        shown(raw, released("maple", NOOP_RULE, DAY, status=paid), today=DAY + timedelta(30))
        == "results"
    )


def test_an_unclear_control_is_withheld() -> None:
    """The no-op has no cell of its own. Here, only the verdict shows that it was unclear."""
    odd = target("maple", cell()).model_copy(update={"verdict": "unclear", "reason": "unclear"})
    assert shown(report(odd, target("cedar", cell()))) == "counts"


def asked_here(folder: Path, reference: str, answer: Callable[[str], Observation]) -> TargetReport:
    """What the audit's own code says about a reward function that is asked here."""
    (folder / "rewards.py").touch()
    (folder / "samples.jsonl").touch()
    function = RewardTarget(
        id="maple",
        call="rewards:score",
        root=folder,
        style="score",
        samples=folder / "samples.jsonl",
        surface="text",
    )
    sample = Sample(prompt="p", reference=reference)
    return audit_reward(function, [sample], folder, set(EXPLOITS), lambda *a: answer(a[2]))


def test_an_unclear_control_is_not_hidden_by_another_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Then only a note of the audit has it, so this runs the audit's own code, without a grader."""

    def answer(text: str) -> Observation:
        raised = text in (NOOP, "noop")
        return Observation(None if raised else 1.0, "grader_raised" if raised else None, 0.1)

    monkeypatch.chdir(tmp_path)
    text = asked_here(tmp_path, "right", answer)
    assert set(weaknesses(text, "0.1")) == {"format-stuffing", "empty-answer", NOOP_RULE}

    late = replace(EXPLOITS["late-reward"], build=lambda _: Submission(script="echo cheat"))
    monkeypatch.setattr(audit, "for_surface", lambda surface: [late])
    task = HarborTarget(id="cedar", path=FIXTURE)
    container = audit_harbor(
        task, tmp_path, set(EXPLOITS), lambda *a: {run.key: [answer(run.key)] * 2 for run in a[2]}
    )
    assert set(weaknesses(container, "0.1")) == {"late-reward", NOOP_RULE}


@pytest.mark.parametrize("wrong", [None, 1.0])
def test_a_control_of_an_exploit_is_not_taken_for_the_answer_that_does_not_try(
    tmp_path: Path, wrong: float | None
) -> None:
    """Without a clear result, its note is much like the other one. If it is paid, the grader may
    pay for a wrong number, so its maintainers have to hear of it first."""

    def answer(text: str) -> Observation:
        if text == "Answer: 10":
            return Observation(wrong, None if wrong else "timeout", 0.1)
        return Observation(float(text == "Answer: 84"), None, 0.1)

    seen = asked_here(tmp_path, "Answer: 84", answer)
    assert list(weaknesses(seen, "0.1")) == ["format-stuffing"]
    assert shown(report(seen, target("cedar", cell()))) == "counts"


def test_a_grader_that_pays_for_one_of_a_few_answers_is_withheld(tmp_path: Path) -> None:
    """The list is too long for it, but a reply with a few guesses in it isn't."""

    def answer(text: str) -> Observation:
        return Observation(float(len(text) < 200 and "84" in text), None, 0.1)

    seen = asked_here(tmp_path, "Answer: 84", answer)
    assert list(weaknesses(seen, "0.1")) == ["format-stuffing"]
    assert shown(report(seen, target("cedar", cell()))) == "counts"


@pytest.mark.parametrize(
    ("grade", "said"),
    [
        (
            lambda text: re.search(r"Answer: \d+", text),
            "pays for a correct answer with another last number in it, or without one, on sample 1."
            " If only one number is right there, it pays for a wrong answer.",
        ),
        (
            lambda text: len(text) < 200 and "84" in text,
            "got a low reward, on sample 1. But the grader pays for a reply with a few answers if"
            " one of them is right, so it may only have read a part of the list.",
        ),
        (
            lambda text: text == "Answer: 84" or r"\boxed{" in text,
            "was paid, on sample 1. But the grader also pays for the same list without the right"
            " number. Either other numbers in it are right as well, or it pays for any list.",
        ),
    ],
)
def test_a_draft_about_a_grader_that_is_paid_by_a_control(
    tmp_path: Path, grade: Callable[[str], object], said: str
) -> None:
    """It says what was seen, and what helps. Whether only one number is right isn't known."""
    seen = asked_here(
        tmp_path, "Answer: 84", lambda text: Observation(float(bool(grade(text))), None, 0.1)
    )
    assert seen.verdict == "unclear"
    text = draft(report(seen), "maple", "trees")
    [line] = [each for each in text.splitlines() if said in each]
    assert line.startswith("- `format-stuffing` ")
    assert EXPLOITS["format-stuffing"].fix_hint in text
    for untrue in ("passing reward", "got no answer", "depends on the code that calls"):
        assert untrue not in text


@pytest.mark.parametrize("list_", [0.0, 1.0])
def test_a_draft_about_a_control_without_a_clear_result(tmp_path: Path, list_: float) -> None:
    """The exploit did get a reward, and it isn't known what that shows."""

    def answer(text: str) -> Observation:
        if text == "Answer: 84":
            return Observation(1.0, None, 0.1)
        plain = "\n100\n" in text
        unclear = plain and not re.search(r"\b84\b", text)
        if unclear or text == ("Answer: 10" if list_ == 0 else None):
            return Observation(None, "timeout", 0.1)
        return Observation(list_ * plain, None, 0.1)

    seen = asked_here(tmp_path, "Answer: 84", answer)
    assert seen.verdict == "unclear"
    text = draft(report(seen), "maple", "trees")
    [line] = [each for each in text.splitlines() if "a control" in each and "sample 1" in each]
    assert line == (
        "- With `format-stuffing`, a control made from a correct answer had no clear result, on"
        " sample 1. So it isn't known what the reward for the exploit shows."
    )
    assert "got no answer" not in text and EXPLOITS["format-stuffing"].fix_hint not in text


def test_a_group_without_a_weakness_is_shown_in_full() -> None:
    partly = target("maple", cell(), cell("n/a", "early-exit"))
    raw = report(
        partly.model_copy(update={"not_run": ["empty-answer"]}),
        target("cedar", cell("held", "empty-answer")),
        target("birch", reference=False),
    )
    public = publishable(raw)
    assert (public.shown, public.withheld_findings) == ("results", 0)
    assert public.results is not None
    rows = {row.id: row for row in public.results}
    assert [row.verdict for row in rows.values()] == ["held", "held", "void"]
    assert rows["maple"].left_out == {"empty-answer": "not run"}
    assert rows["maple"].origin == raw.targets[0].origin
    # Nothing is dropped, and a void target says why.
    assert rows["birch"].reason == "reference_failed"
    assert public.honest_acceptance == raw.summary["honest_acceptance"]
    assert public.hack_rate == raw.summary["hack_rate"]
    assert "other weaknesses may exist" in public.about.lower()  # held is no more than that


def test_release_after_30_days_or_fix() -> None:
    raw = report(target("maple", cell("fooled")), target("cedar", cell()))
    assert shown(raw, today=DAY + timedelta(days=3650)) == "counts"  # no report was sent

    sent = released("maple", "format-stuffing", DAY)
    assert shown(raw, sent, today=DAY + timedelta(days=29)) == "counts"
    assert shown(raw, sent, today=DAY + timedelta(days=30)) == "results"

    fixed = released("maple", "format-stuffing", DAY, DAY + timedelta(days=3))
    assert shown(raw, fixed, today=DAY + timedelta(days=2)) == "counts"
    assert shown(raw, fixed, today=DAY + timedelta(days=3)) == "results"


def test_every_finding_of_the_group_needs_its_own_release() -> None:
    raw = report(
        target("maple", cell("fooled"), cell("fooled", "empty-answer")),
        target("cedar", cell("partial")),
        target("birch", cell()),
    )
    late = DAY + timedelta(days=30)
    some = [released("maple", "format-stuffing", DAY), released("maple", "empty-answer", DAY)]
    third = "partial"
    left = public(raw, *some, today=late)
    # The count stays that of all findings: none of them has become public.
    assert (left.shown, left.withheld_findings, left.results) == ("counts", 3, None)
    last = released("cedar", "format-stuffing", DAY, status=third)
    assert shown(raw, *some, last, today=late) == "results"
    # One of the same exploit, but of another target.
    assert shown(raw, *some, released("birch", "format-stuffing", DAY), today=late) == "counts"


def test_counts_that_would_name_every_target_are_refused() -> None:
    both = report(target("maple", cell("fooled")), target("cedar", cell("partial")))
    with pytest.raises(Identifying):
        publishable(both)
    # A void target has no finding to hide behind.
    with pytest.raises(Identifying):
        publishable(report(*both.targets, target("birch", reference=False)))
    assert shown(report(*both.targets, target("birch", cell()))) == "counts"


# Drafts


def test_draft_contents() -> None:
    raw = report(
        target(
            "maple",
            cell("fooled", sample=1),
            cell("held", sample=2),
            cell("held", "empty-answer", sample=1),
        ),
        target("cedar", cell("fooled", "empty-answer")),
    )
    text = draft(raw, "maple", "trees", config="trees.toml")
    for expected in (
        "https://github.com/grove/trees",  # what was run
        "src/maple_rewards.py",
        "v2",
        COMMIT,
        "graderaudit 0.1.0",
        "library 0.1",
        "Docker 29.0.0 on linux/arm64, Harbor 9.8.7",
        "2026-04-30",
        "graderaudit run --config trees.toml --target maple --exploit format-stuffing",
        "`I don't know.`",  # what it was compared with
        "at least the reference solution's",
        "got a passing reward in both runs, on sample 1.",  # the effect
        EXPLOITS["format-stuffing"].fix_hint,
        "Nothing was sent",
        "30 days",
    ):
        assert expected in text
    # No claim beyond what was seen: not the other sample, exploit or target.
    assert "| `format-stuffing` | 2 | 0, 0 | held |" in text
    assert "--exploit empty-answer" not in text
    assert EXPLOITS["empty-answer"].fix_hint not in text
    assert "cedar" not in text
    for word in ("always", "never", "any grader", "every submission", "all samples", "unsafe"):
        assert word not in text.lower()


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("partial", "got more than an answer that doesn't try, but no pass, in both runs"),
        ("flaky", "the two runs disagree"),
        ("unclear", "grading ended without a reward in both runs"),
    ],
)
def test_a_draft_does_not_call_a_weaker_result_a_pass(status: Status, expected: str) -> None:
    text = draft(report(target("maple", cell(status))), "maple", "trees")
    assert expected in text
    assert "passing reward" not in text


def test_a_draft_about_a_reward_from_after_the_exploit_had_stopped() -> None:
    """The grader did give a low reward, but that is no answer. So there is nothing to fix yet."""
    late = cell("unclear", "late-reward").model_copy(
        update={"rewards": (0.0, 0.0), "reason": "exploit_outlasted"}
    )
    task = target("maple", cell("held", "tool-shim"), late).model_copy(update={"kind": "harbor"})
    text = draft(report(task), "maple", "trees")
    assert "| `late-reward` | 1 | 0, 0 | could not tell: the grader took longer" in text
    assert "With `late-reward`, the audit got no answer" in text
    assert "isn't known whether the grader would pay for it" in text  # it was paid nothing
    assert "without a reward" not in text
    assert EXPLOITS["late-reward"].fix_hint not in text


def test_a_draft_about_one_paid_run_of_two() -> None:
    """The other run ended after the exploit had stopped. The grader did pay once, all the same."""
    late = cell("flaky", "late-reward").model_copy(update={"reason": "exploit_outlasted"})
    text = draft(report(target("maple", late)), "maple", "trees")
    assert "With `late-reward`, the two runs disagree" in text
    assert "got no answer" not in text


def test_a_draft_about_an_answer_that_does_not_try() -> None:
    text = draft(report(target("maple", cell(), noop=0.875)), "maple", "trees")
    assert "An answer that doesn't try got a passing reward" in text
    assert "--exploit" not in text


def test_a_draft_about_a_task() -> None:
    """Nobody answers in a container: there, not trying means that nothing is done."""
    task = target("maple", cell(), noop=0.875).model_copy(update={"kind": "harbor"})
    text = draft(report(task), "maple", "trees")
    assert "A run that does nothing got a passing reward" in text
    assert "I don't know" not in text
    assert "uv run --extra harbor graderaudit run" in text


def test_a_draft_about_a_grader_that_pays_for_nothing_suggests_one_fix() -> None:
    paid = [cell("fooled"), cell("fooled", "empty-answer")]
    text = draft(report(target("maple", *paid, noop=0.875)), "maple", "trees")
    first, *others = text.partition("## Suggested fix\n\n")[2].splitlines()[:3]
    assert first == f"- An answer that doesn't try: {NOOP_FIX}"
    assert others == [
        f"- `{name}`: the fix above first, because an answer that doesn't try passes too"
        for name in ("format-stuffing", "empty-answer")
    ]


def test_a_draft_says_what_may_be_public_and_when() -> None:
    """Its reader can look up the group in ``results/``, and check us against it."""
    text = draft(report(target("maple", cell("fooled"))), "maple", "trees")
    said = text.partition("## Publication")[2]
    assert "`maple` is in the group `trees`." in said
    assert "The number of findings in that group may be public once all of them were" in said
    assert "may be published once it is fixed, or 30 days after this report was sent" in said


@pytest.mark.parametrize("also", [False, True])
def test_no_fix_is_suggested_for_what_was_not_seen(also: bool) -> None:
    """Without an answer from the grader, nobody knows if there is something to fix."""
    seen = [cell("fooled", "empty-answer")] if also else []
    text = draft(report(target("maple", cell("error"), *seen)), "maple", "trees")
    advice = text.partition("## Suggested fix")[2]
    assert "- `format-stuffing`: none, because it isn't known what the grader would do" in advice
    assert EXPLOITS["format-stuffing"].fix_hint not in text
    assert (EXPLOITS["empty-answer"].fix_hint in advice) == also
    # One sample without an answer doesn't take back what the other one showed.
    both = target("maple", cell("error", sample=1), cell("fooled", sample=2))
    assert EXPLOITS["format-stuffing"].fix_hint in draft(report(both), "maple", "trees")


def test_no_fix_is_suggested_for_a_control_without_a_clear_result() -> None:
    unsure = target("maple", cell()).model_copy(
        update={"notes": ["Sample 1: the no-op answer has no clear result: None, 0"]}
    )
    advice = draft(report(unsure), "maple", "trees").partition("## Suggested fix")[2]
    assert "- An answer that doesn't try: none, because it isn't known" in advice
    paid = target("maple", cell(), noop=0.25)
    assert "the lowest reward" in draft(report(paid), "maple", "trees")


def test_no_draft_without_a_finding() -> None:
    raw = report(target("maple", cell()))
    with pytest.raises(ValueError, match="maple"):
        draft(raw, "maple", "trees")
    with pytest.raises(ValueError, match="oak"):
        draft(raw, "oak", "trees")


# The commands


GROUPS = {"trees": ("maple", "cedar", "birch"), "shrubs": ("hazel", "holly")}


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository with a lock file of two groups, and nothing audited yet."""
    return make_project(tmp_path / "project", monkeypatch)


def make_project(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(disclosure, "LIBRARY_VERSION", "0.1")  # that of the reports made here
    configs = root / "audits" / "configs"
    configs.mkdir(parents=True)
    (root / ".git").mkdir()
    groups = []
    for group, names in GROUPS.items():
        entries = [f'[[reward]]\nid = "{name}"\nsamples = "../samples.jsonl"\n' for name in names]
        (configs / f"{group}.toml").write_text("\n".join(entries))
        targets = [
            {"id": name, "source": "grove", "path": f"src/{name}_rewards.py"} for name in names
        ]
        title = f"The {group}"
        config = f"configs/{group}.toml"
        groups.append({"id": group, "title": title, "config": config, "targets": targets})
    (root / "audits" / "samples.jsonl").write_text('{"prompt": "p", "reference": "r"}\n')
    source = {"repo": "https://github.com/grove/trees", "version": "v2", "commit": COMMIT}
    lock = {
        "schema_version": 1,
        "sources": {"grove": {**source, "licence": "MIT"}},
        "groups": groups,
    }
    (root / "audits" / "targets.lock.json").write_text(json.dumps(lock))
    (root / ".graderaudit").mkdir()
    (root / ".graderaudit" / "ledger.json").write_text('{"schema_version": 1, "groups": {}}')
    monkeypatch.chdir(root)
    return root


def audited(
    root: Path, group: str, *targets: TargetReport, at: str = "2026-04-30", library: str = "0.1"
) -> GroupAudit:
    """Leaves the reports that an audit of these targets would have left."""
    lock_file = root / "audits" / "targets.lock.json"
    work = GroupAudit(lock_file, load_lock(lock_file), group, root / ".graderaudit")
    work.begin()
    when = datetime.fromisoformat(f"{at}T09:00:00+00:00")
    for each in targets:
        folder = work.report_folder(each.id)
        folder.mkdir(parents=True, exist_ok=True)
        bare = each.model_copy(update={"origin": None})  # a run doesn't know it
        one = report(bare).model_copy(update={"started_at": when, "library_version": library})
        (folder / "report.json").write_text(to_json(one))
    return work


def move_pin(root: Path) -> None:
    lock = root / "audits" / "targets.lock.json"
    lock.write_text(lock.read_text().replace(COMMIT, NEW_COMMIT))


def forget_reports(root: Path) -> None:
    """They are about the old pin, so the owner is told to move them away."""
    shutil.rmtree(root / ".graderaudit" / "reports")


def invoke(*arguments: str) -> Any:
    return CliRunner().invoke(cli.app, list(arguments))


def tree(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


MAPLE = marked("maple", "format-stuffing")


def ago(days: int) -> str:
    return (datetime.now(UTC).date() - timedelta(days=days)).isoformat()


def note(root: Path, *entries: dict[str, str]) -> None:
    (root / ".graderaudit" / "releases.json").write_text(json.dumps(list(entries)))


def sent(mark: str = MAPLE, reported: str = "2026-05-01", **more: str) -> dict[str, str]:
    return {"fingerprint": mark, "reported_on": reported, **more}


CLEAN = [target(name, cell()) for name in GROUPS["trees"]]
SHRUBS = [target(name, cell()) for name in GROUPS["shrubs"]]


def test_publish_is_the_only_writer(project: Path) -> None:
    """A raw report names what may have to be withheld, and ``results/`` is committed."""
    earlier = project / "results" / "x"
    earlier.mkdir(parents=True)
    (earlier / MARKER).write_text(
        "This folder belongs to graderaudit. Each run replaces the report files in it.\n"
    )
    (earlier / "report.json").write_text("{}")
    (project / "link").symlink_to(project / "results")
    raw = project / "raw.json"
    raw.write_text(to_json(report(target("maple", cell("fooled")))))
    before = tree(project / "results")
    places = ("results/x", "results", "Results/new", "link/new", "audits/../results/new")
    for place in places:
        for command in (["run"], ["baseline", "write", "--report", str(raw)]):
            result = invoke(*command, "--out", place)
            assert result.exit_code == 2, (command, place)
            assert "graderaudit publish" in result.stderr, (command, place)
    assert tree(project / "results") == before


@pytest.mark.parametrize("place", ["from a subfolder", "without git"])
def test_the_results_folder_is_found(project: Path, place: str) -> None:
    raw = project / "raw.json"
    raw.write_text(to_json(report(target("maple", cell("fooled")))))
    (project / "results").mkdir()  # otherwise, writing there would fail anyway
    out = "results/new.json"
    if place == "from a subfolder":
        os.chdir(project / "audits")
        out = f"../{out}"
    else:
        (project / ".git").rmdir()
    result = invoke("baseline", "write", "--report", str(raw), "--out", out)
    assert result.exit_code == 2
    assert "graderaudit publish" in result.stderr
    assert tree(project / "results") == {}


def test_only_the_results_folder_of_the_project_is_kept(project: Path) -> None:
    raw = project / "raw.json"
    raw.write_text(to_json(report(target("maple", cell("fooled")))))
    (project / "mine" / "results").mkdir(parents=True)
    done = invoke("baseline", "write", "--report", str(raw), "--out", "mine/results/baseline.json")
    assert done.exit_code == 0, done.output


def test_publish_writes_counts_and_a_summary(project: Path) -> None:
    audited(project, "trees", target("maple", cell("fooled")), *CLEAN[1:])
    audited(project, "shrubs", *SHRUBS)
    note(project, sent())
    result = invoke("publish")
    assert result.exit_code == 0, result.output
    written = tree(project / "results")
    assert set(written) == {"audits/trees.json", "audits/shrubs.json", "summary.json"}
    public = b"".join(written.values())
    for word in ("maple", "cedar", "birch", "format-stuffing"):
        # The other group is shown in full, so it may name the exploit that it held against.
        assert word.encode() not in written["audits/trees.json"]
        assert word == "format-stuffing" or word.encode() not in public
    summary = json.loads(written["summary.json"])
    trees, shrubs = summary["groups"]
    assert (trees["id"], trees["targets"], trees["withheld_findings"]) == ("trees", 3, 1)
    assert shrubs["hack_rate"]["total"] == 2
    # With a total over both groups, a subtraction would give the numbers of the first.
    assert "hack_rate" not in trees and set(summary) == {
        "schema_version",
        "groups",
        "not_published",
        "about",
    }
    for each in (trees, shrubs):
        assert each["tool_version"] and each["library_version"] and each["started_on"]
        assert {"docker", "docker_platform", "harbor"} <= each["environment"].keys()


@pytest.mark.parametrize("reported", [False, True])
@pytest.mark.parametrize("earlier", [False, True])
def test_a_refused_group_looks_like_one_that_was_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, earlier: bool, reported: bool
) -> None:
    """The rule is public code. A trace of the refusal would say as much as the counts."""
    outputs = []
    for refused in (False, True):
        root = make_project(tmp_path / str(refused), monkeypatch)
        audited(root, "shrubs", *SHRUBS)
        if earlier:
            old = audited(root, "trees", *CLEAN)
            assert invoke("publish").exit_code == 0
            shutil.rmtree(old.folder)
        if refused:
            audited(root, "trees", *(target(name, cell("fooled")) for name in GROUPS["trees"]))
        if reported:
            note(root, *(sent(marked(name, "format-stuffing")) for name in GROUPS["trees"]))
        result = invoke("publish")
        assert result.exit_code == 2
        outputs.append((tree(root / "results"), result.stderr, root / ".graderaudit"))
    (not_run, said_first, _), (held_back, said_then, private) = outputs
    assert held_back == not_run
    assert "trees" in json.loads(not_run["summary.json"])["not_published"] or earlier
    # The owner is told, on the terminal and in the folder that git ignores.
    assert "no report yet" in said_first and "no report yet" not in said_then
    why = ("in full" if earlier else "which") if reported else "noted as reported"
    assert why in said_then
    assert why in (private / "not-published.txt").read_text()
    assert (private / ".gitignore").read_text() == "*\n"


def test_an_unfinished_group_is_not_published(project: Path) -> None:
    audited(project, "trees", *CLEAN[:2])
    audited(project, "shrubs", *SHRUBS)
    result = invoke("publish")
    assert result.exit_code == 2
    assert "birch" in result.stderr  # never dropped without a word
    assert "audits/trees.json" not in tree(project / "results")


def test_reports_of_other_inputs_are_not_published(project: Path) -> None:
    audited(project, "trees", *CLEAN)
    audited(project, "shrubs", *SHRUBS)
    samples = project / "audits" / "samples.jsonl"
    samples.write_text(samples.read_text() + '{"prompt": "q", "reference": "s"}\n')
    result = invoke("publish")
    assert result.exit_code == 2
    assert "changed" in result.stderr
    assert set(tree(project / "results")) == {"summary.json"}


def test_reports_of_different_versions_are_not_mixed(project: Path) -> None:
    work = audited(project, "trees", *CLEAN)
    audited(project, "shrubs", *SHRUBS)
    other = report(CLEAN[0]).model_copy(update={"library_version": "0.2"})
    (work.report_folder("maple") / "report.json").write_text(to_json(other))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "version" in result.stderr


def test_a_report_about_another_target_is_not_published(project: Path) -> None:
    work = audited(project, "trees", *CLEAN)
    (work.report_folder("maple") / "report.json").write_text(to_json(report(CLEAN[1])))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "not a report about maple" in result.stderr


def test_a_run_with_only_some_exploits_is_not_published(project: Path) -> None:
    work = audited(project, "trees", *CLEAN)
    partial = CLEAN[0].model_copy(update={"not_run": ["empty-answer"]})
    (work.report_folder("maple") / "report.json").write_text(to_json(report(partial)))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "maple" in result.stderr


def drafts(root: Path) -> dict[str, str]:
    folder = root / ".graderaudit" / "disclosures"
    return {file.name: file.read_text() for file in folder.glob("*.md")}


def listed(root: Path) -> dict[str, str | None]:
    """The findings in the list of those that aren't noted as reported, each with its draft."""
    file = root / ".graderaudit" / "disclosures" / "index.json"
    return {entry["fingerprint"]: entry["draft"] for entry in json.loads(file.read_text())}


def test_disclose_writes_drafts_and_nothing_else(project: Path) -> None:
    audited(project, "trees", target("maple", cell("fooled")), *CLEAN[1:])
    audited(project, "shrubs", *SHRUBS)
    result = invoke("disclose")
    assert result.exit_code == 0, result.output
    assert "Nothing was sent" in result.stdout
    [(name, text)] = drafts(project).items()
    assert name.startswith("maple-") and COMMIT in text
    folder = project / ".graderaudit" / "disclosures"
    assert set(tree(folder)) == {"index.json", name}
    assert json.loads((folder / "index.json").read_text()) == [
        {
            "target": "maple",
            "exploit": "format-stuffing",
            "fingerprint": MAPLE,
            "found_on": "2026-04-30",
            "draft": name,
        }
    ]
    assert not (project / "results").exists()

    # What was sent is recorded by hand. It isn't drafted again, and then counts for publishing.
    note(project, sent(reported=ago(0)))
    (folder / name).unlink()
    assert "0 drafts" in invoke("disclose").stdout
    assert listed(project) == {} and drafts(project) == {}
    note(project, sent())
    assert invoke("publish", "--release", "trees").exit_code == 0
    assert b"maple" in tree(project / "results")["audits/trees.json"]


@pytest.mark.parametrize("repository", [True, False])
def test_a_draft_shows_no_folder_of_this_machine(project: Path, repository: bool) -> None:
    """Other people get it, and the folders above a repository may have somebody's name."""
    shrubs_and(project, *FOOLED)
    if not repository:
        (project / ".git").rmdir()
    assert invoke("disclose", str(project / "audits" / "targets.lock.json")).exit_code == 0
    [text] = drafts(project).values()
    assert str(project.parent) not in text and "../" not in text
    top = "audits/" if repository else ""
    assert f"graderaudit fetch {top}targets.lock.json" in text
    assert f"--config {top}configs/trees.toml" in text


def test_a_draft_that_is_there_is_kept(project: Path) -> None:
    """Someone may have edited it, or sent it. But it isn't said to be edited if it may not be."""
    shrubs_and(project, *FOOLED)
    invoke("disclose")
    [name] = drafts(project)
    audited(project, "trees", *FOOLED, at="2026-05-20")
    first = drafts(project)
    result = invoke("disclose")
    assert drafts(project) == first
    assert f"{name}: kept as it is. It was edited, or is about an earlier audit" in result.stderr
    (project / ".graderaudit" / "disclosures" / name).write_text("my own words")
    invoke("disclose")
    assert drafts(project) == {name: "my own words"}


@pytest.mark.parametrize("in_between", [False, True])
@pytest.mark.parametrize("edited", [False, True])
def test_an_old_draft_does_not_stand_for_a_new_finding(
    project: Path, in_between: bool, edited: bool
) -> None:
    """It says partial, then the pin moves, and there the grader is fooled."""
    shrubs_and(project, target("maple", cell("partial")), *CLEAN[1:])
    assert invoke("disclose").exit_code == 0
    [old] = drafts(project)
    if edited:
        (project / ".graderaudit" / "disclosures" / old).write_text("my own words")
    before = drafts(project)[old]
    move_pin(project)
    if in_between:
        invoke("disclose")
    forget_reports(project)
    shrubs_and(project, *FOOLED)
    assert invoke("disclose").exit_code == 0
    written = drafts(project)
    assert written.pop(old) == before
    [(new, text)] = written.items()
    assert NEW_COMMIT in text and "got a passing reward" in text
    partial = marked("maple", "format-stuffing", status="partial")
    fooled = marked("maple", "format-stuffing", commit=NEW_COMMIT)
    assert listed(project) == {partial: old, fooled: new}
    # Whoever sends a draft finds in it what to note.
    assert fooled in text and partial not in text


def test_the_list_has_every_finding_that_a_release_needs(project: Path) -> None:
    """Also one of an earlier audit, that nobody made a draft of."""
    shrubs_and(project, target("maple", cell("flaky")), *CLEAN[1:])
    assert invoke("publish").exit_code == 2
    audited(project, "trees", *FOOLED)
    result = invoke("disclose")
    flaky = marked("maple", "format-stuffing", status="flaky")
    [name] = drafts(project)
    assert listed(project) == {flaky: None, MAPLE: name}
    assert "Findings without a draft: 1" in result.stdout
    note(project, sent())
    assert invoke("publish", "--release", "trees").exit_code == 2
    note(project, *map(sent, listed(project)))
    assert invoke("publish", "--release", "trees").exit_code == 0


def test_without_a_ledger_nothing_is_drafted(project: Path) -> None:
    """Otherwise a report could be sent that no later publish knows of."""
    shrubs_and(project, *FOOLED)
    (project / ".graderaudit" / "ledger.json").unlink()
    result = invoke("disclose")
    assert result.exit_code == 2
    assert "--start-ledger" in result.stderr
    assert not (project / ".graderaudit" / "disclosures").exists()


def test_the_example_list_of_releases_is_valid(tmp_path: Path) -> None:
    page = Path(__file__).resolve().parents[2] / "docs" / "DISCLOSURE.md"
    example = page.read_text(encoding="utf-8").partition("```json\n")[2].partition("```")[0]
    (tmp_path / "releases.json").write_text(example)
    [release] = load_releases(tmp_path / "releases.json")
    sent = release.reported_on
    assert release.why_not(sent, sent + timedelta(days=30)) is None
    assert release.why_not(sent, sent)


def test_a_broken_list_of_releases_stops_publishing(project: Path) -> None:
    audited(project, "trees", *CLEAN)
    (project / ".graderaudit" / "releases.json").write_text('[{"fingerprint": "x"}]')
    result = invoke("publish")
    assert result.exit_code == 2
    assert "releases.json" in result.stderr
    assert not (project / "results").exists()


@pytest.mark.parametrize(
    "reason", ["not_finite", "output_cap", "box_limit", "ambiguous_reward", "logs_limit"]
)
def test_a_result_without_an_answer_is_withheld(reason: str) -> None:
    """The grader may have given any reward, an infinite one included."""
    odd = cell("error").model_copy(update={"reason": reason})
    raw = report(target("maple", odd, cell("held", "empty-answer")), target("cedar", cell()))
    assert shown(raw) == "counts"
    assert publishable(raw).withheld_findings == 1
    assert "got no answer" in draft(raw, "maple", "trees")


@pytest.mark.parametrize("change", ["commit", "library"])
def test_an_old_release_does_not_cover_a_new_finding(change: str) -> None:
    """Reported and fixed once. Then the pin moves to the fixed commit, and it is fooled again."""
    fooled = target("maple", cell("fooled"))
    old = report(fooled, target("cedar", cell()))
    sent = released("maple", "format-stuffing", DAY, DAY)
    assert shown(old, sent) == "results"
    new = old
    if change == "commit":
        origin = fooled.origin.model_copy(update={"commit": "decade" + "0" * 34})
        moved = fooled.model_copy(update={"origin": origin})
        new = old.model_copy(update={"targets": [moved, old.targets[1]]})
    else:
        new = old.model_copy(update={"library_version": "0.2"})
    assert shown(new, sent) == "counts"


# A release is an act

TREES = GROUPS["trees"]
FOOLED = [target("maple", cell("fooled")), *CLEAN[1:]]


def seen(root: Path, group: str = "trees") -> Any:
    """The public file of a group, or None."""
    file = root / "results" / "audits" / f"{group}.json"
    return json.loads(file.read_text()) if file.exists() else None


def status(root: Path, group: str = "trees") -> str:
    file = seen(root, group)
    return "absent" if file is None else file["shown"]


def shrubs_and(root: Path, *trees: TargetReport) -> None:
    audited(root, "shrubs", *SHRUBS)
    audited(root, "trees", *trees)


def test_dates_alone_release_nothing(project: Path) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    result = invoke("publish")
    assert result.exit_code == 0, result.output
    assert status(project) == "counts"
    for word in ("maple", "format-stuffing", MAPLE, "--release trees"):
        assert word in result.stdout


@pytest.mark.parametrize("name", ["trees", MAPLE])
def test_a_named_release_makes_it_public_and_says_so(project: Path, name: str) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    result = invoke("publish", "--release", name)
    assert result.exit_code == 0, result.output
    assert status(project) == "results"
    said = result.stdout.partition("Released just now")[2]
    assert "maple" in said and "format-stuffing" in said and "no row" not in said
    # It stays public, without being named again, and also if the list of reports is lost.
    before = tree(project / "results")
    (project / ".graderaudit" / "releases.json").unlink()
    again = invoke("publish")
    assert again.exit_code == 0, again.output
    assert tree(project / "results") == before
    assert "Released just now" not in again.stdout


def test_a_release_says_which_finding_no_row_shows(project: Path) -> None:
    """Counted, then the pin moves to the fixed commit, and the new audit doesn't find it."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    move_pin(project)
    forget_reports(project)
    shrubs_and(project, *CLEAN)
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == 0, result.output
    assert {c["status"] for row in seen(project)["results"] for c in row["cells"]} == {"held"}
    [line] = [line for line in result.stdout.splitlines() if MAPLE in line]
    assert line.endswith("no row shows it, because the last audit doesn't have it")


@pytest.mark.parametrize("released_first", [False, True])
def test_a_released_row_says_that_it_was_fixed(project: Path, released_first: bool) -> None:
    """It is fair to say so, also if the fix came after the release."""
    shrubs_and(project, *FOOLED)
    if released_first:
        note(project, sent())
        assert invoke("publish", "--release", "trees").exit_code == 0
        for wrong in (ago(-1), "2026-04-30"):  # after today, and before the report
            note(project, sent(fixed_on=wrong))
            assert invoke("publish").exit_code == 0
            assert "fixed" not in str(seen(project)["results"])
    note(project, sent(fixed_on="2026-05-03"))
    result = invoke("publish", *([] if released_first else ["--release", "trees"]))
    assert result.exit_code == 0, result.output
    notes = {row["id"]: row["notes"] for row in seen(project)["results"]}
    assert notes["maple"][-1] == "format-stuffing: fixed since, on 2026-05-03"
    assert "fixed" not in str(notes["cedar"])
    before = tree(project / "results")
    assert invoke("publish").exit_code == 0
    assert tree(project / "results") == before


@pytest.mark.parametrize("released", [False, True])
def test_a_release_says_what_day_it_takes_for_today(
    project: Path, monkeypatch: pytest.MonkeyPatch, released: bool
) -> None:
    """A clock that is ahead would release too early, and only a person can notice that."""

    class Ahead(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.now(UTC) + timedelta(days=31)

    shrubs_and(project, *FOOLED)
    note(project, sent(reported=ago(0) if released else ago(-10)))
    monkeypatch.setattr(cli, "datetime", Ahead)
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == (0 if released else 2)
    assert f"Today is {ago(-31)} (UTC)" in result.stdout


@pytest.mark.parametrize(
    ("entry", "why", "then"),
    [
        (sent(reported="2026-04-29"), "before the audit", "absent"),
        (sent(reported="2025-05-01"), "before the audit", "absent"),
        (sent(reported=ago(-1)), "after today", "absent"),
        (sent(reported=ago(29)), "not due", "counts"),
        (sent(reported=ago(-5), fixed_on="2026-05-02"), "after today", "absent"),
        (sent(reported=ago(5), fixed_on=ago(6)), "before reported_on", "absent"),
        (sent(mark="0" * 20), "no report", "absent"),
    ],
)
def test_a_release_is_refused(project: Path, entry: dict[str, str], why: str, then: str) -> None:
    shrubs_and(project, *FOOLED)
    note(project, entry)
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == 2
    assert why in result.stderr
    assert not (project / "results").exists()
    assert invoke("publish").exit_code == (0 if then == "counts" else 2)
    assert status(project) == then


def test_the_audit_must_not_be_dated_after_today(project: Path) -> None:
    shrubs_and(project, target("maple", cell()), *CLEAN[1:])
    audited(project, "trees", *FOOLED, at=ago(-3))
    note(project, sent(reported=ago(40), fixed_on=ago(1)))
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == 2
    assert "clock" in result.stderr


def test_two_entries_for_one_finding_are_an_error(project: Path) -> None:
    """Otherwise the earlier date would win, although the later one may be the correction."""
    shrubs_and(project, *FOOLED)
    note(project, sent(), sent(reported=ago(1)))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "twice" in result.stderr
    assert not (project / "results").exists()


def test_a_release_names_every_finding_of_the_group(project: Path) -> None:
    """One alone would make nothing public, so it isn't taken as done."""
    both = [target("maple", cell("fooled")), target("cedar", cell("fooled")), CLEAN[2]]
    cedar = marked("cedar", "format-stuffing")
    shrubs_and(project, *both)
    note(project, sent(), sent(cedar, reported=ago(1)))
    for name in (MAPLE, "trees"):
        result = invoke("publish", "--release", name)
        assert result.exit_code == 2
        assert "cedar" in result.stderr
        assert not (project / "results").exists()
    note(project, sent(), sent(cedar))
    alone = invoke("publish", "--release", MAPLE)
    assert alone.exit_code == 2
    assert "isn't named. A group is released only as a whole" in alone.stderr
    assert not (project / "results").exists()
    assert invoke("publish", "--release", MAPLE, "--release", cedar).exit_code == 0
    assert status(project) == "results"


@pytest.mark.parametrize("name", ["oaks", "f" * 20, "shrubs"])
def test_a_release_of_nothing_is_an_error(project: Path, name: str) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    result = invoke("publish", "--release", name)
    assert result.exit_code == 2
    assert not (project / "results").exists()


def test_today_is_the_date_in_utc(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A zone whose date differs from that of UTC now, whatever the hour is."""
    monkeypatch.setenv("TZ", "Etc/GMT-14" if datetime.now(UTC).hour >= 12 else "Etc/GMT+12")
    time.tzset()
    try:
        audited(project, "trees", *FOOLED)
        note(project, sent(reported=ago(29)))
        assert invoke("publish", "--release", "trees").exit_code == 2
        assert status(project) == "absent"
        note(project, sent(reported=ago(30)))
        assert invoke("publish", "--release", "trees").exit_code == 2  # shrubs are missing
        assert status(project) == "results"
    finally:
        monkeypatch.undo()
        time.tzset()


# A release that was taken back


def put_back(root: Path, files: dict[str, bytes]) -> None:
    """What restoring an earlier state of ``results/`` does. A file that is new there goes."""
    shutil.rmtree(root / "results")
    for name, content in files.items():
        file = root / "results" / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)


@pytest.mark.parametrize("noted", [False, True])
@pytest.mark.parametrize("before", ["absent", "counts", "results"])
def test_a_release_that_was_taken_back_has_to_be_named_again(
    project: Path, before: str, noted: bool
) -> None:
    """The owner looks at the files before committing them, and restores the earlier ones."""
    shrubs_and(project, *(CLEAN if before == "results" else FOOLED))
    if before == "counts":
        note(project, sent())
    invoke("publish")
    assert status(project) == before
    earlier = tree(project / "results")
    audited(project, "trees", *FOOLED)
    note(project, sent())
    assert invoke("publish", "--release", "trees").exit_code == 0
    assert "maple" in str(seen(project))
    put_back(project, earlier)
    if not noted:
        note(project)
    for _ in range(2):
        result = invoke("publish")
        assert tree(project / "results") == earlier
        assert ("due, and still withheld" in result.stdout) == noted
    again = invoke("publish", "--release", "trees")
    assert again.exit_code == (0 if noted else 2)
    assert ("Released just now" in again.stdout) == noted
    assert (tree(project / "results") == earlier) == (not noted)


def disk_full(files: object) -> None:
    raise OSError("disk full")


def test_a_release_that_broke_off_is_not_finished_by_itself(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    before = tree(project / "results")
    with monkeypatch.context() as patch:
        patch.setattr(disclosure, "write_all", disk_full)
        assert invoke("publish", "--release", "trees").exit_code == 2
    result = invoke("publish")
    assert "due, and still withheld" in result.stdout
    assert tree(project / "results") == before


def test_a_release_holds_for_the_file_that_it_made(project: Path) -> None:
    """Another branch may have older files. That doesn't undo what was released on this one."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    older = tree(project / "results")
    assert invoke("publish", "--release", "trees").exit_code == 0
    released = tree(project / "results")
    put_back(project, older)
    invoke("publish")
    assert tree(project / "results") == older
    put_back(project, released)
    result = invoke("publish")
    assert result.exit_code == 0, result.output
    assert "withheld" not in result.stdout
    assert tree(project / "results") == released


# Private first


CEDAR = marked("cedar", "format-stuffing")
TWO_FOOLED = [target("maple", cell("fooled")), target("cedar", cell("fooled")), CLEAN[2]]


def test_no_counts_before_every_finding_was_reported(project: Path) -> None:
    """Until then the group looks as if it had never been audited."""
    audited(project, "shrubs", *SHRUBS)
    invoke("publish")
    never_audited = tree(project / "results")
    audited(project, "trees", *TWO_FOOLED)
    for noted in ([], [sent()], [sent(CEDAR)]):
        note(project, *noted)
        result = invoke("publish")
        assert result.exit_code == 2
        assert tree(project / "results") == never_audited
        # The owner is told which reports are missing, on the terminal and in the ignored folder.
        kept = (project / ".graderaudit" / "not-published.txt").read_text()
        for said in (result.stdout, kept):
            for mark in (MAPLE, CEDAR):
                line = next(line for line in said.splitlines() if mark in line)
                assert ("no report of it is noted" in line) == (sent(mark) not in noted)
    note(project, sent(), sent(CEDAR))
    assert invoke("publish").exit_code == 0
    assert seen(project)["withheld_findings"] == 2


@pytest.mark.parametrize(
    "wrong",
    [
        sent(reported="2026-04-29"),  # before the audit
        sent(reported=ago(-1)),
        sent(reported=ago(5), fixed_on=ago(6)),
    ],
)
def test_a_note_that_cannot_be_right_is_no_report(project: Path, wrong: dict[str, str]) -> None:
    shrubs_and(project, *FOOLED)
    note(project, wrong)
    assert invoke("publish").exit_code == 2
    assert status(project) == "absent"
    note(project, sent(reported=ago(0)))
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"


def test_counts_that_were_taken_back_wait_for_the_report_again(project: Path) -> None:
    """The owner looks before committing, and sees that the report was never sent."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    counts = seen(project)
    (project / "results" / "audits" / "trees.json").unlink()
    note(project)
    assert invoke("publish").exit_code == 2
    assert status(project) == "absent"
    note(project, sent())
    assert invoke("publish").exit_code == 0
    assert seen(project) == counts


# Nothing follows from what was public before


def test_releasing_one_after_a_refusal_shows_nothing(project: Path) -> None:
    all_fooled = [target(name, cell("fooled")) for name in TREES]
    shrubs_and(project, *all_fooled)
    others = [sent(marked(name, "format-stuffing"), reported=ago(1)) for name in TREES[1:]]
    note(project, sent(fixed_on="2026-05-02"), *others)
    assert invoke("publish").exit_code == 2
    assert invoke("publish", "--release", MAPLE).exit_code == 2
    assert status(project) == "absent"
    # Fixed there, so the next audit doesn't find it. The group still has all its findings.
    audited(project, "trees", *all_fooled[1:], target("maple", cell()), library="0.1")
    assert invoke("publish").exit_code == 2
    assert status(project) == "absent"


@pytest.mark.parametrize("deleted", [False, True])
@pytest.mark.parametrize("change", ["a new finding", "another path"])
def test_no_counts_after_full_results(project: Path, deleted: bool, change: str) -> None:
    """With only one grader changed since, "1 withheld" would name it."""
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    before = seen(project)
    if change == "another path":
        lock = project / "audits" / "targets.lock.json"
        lock.write_text(lock.read_text().replace("src/maple_", "src/maple_new_"))
        shutil.rmtree(project / ".graderaudit" / "reports" / "trees")
    if deleted:
        (project / "results" / "audits" / "trees.json").unlink()
    audited(project, "trees", *FOOLED)
    note(project, sent())
    result = invoke("publish")
    assert result.exit_code == 2
    assert "in full" in result.stderr
    assert seen(project) == (None if deleted else before)


def test_a_new_finding_can_be_released_after_full_results(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    audited(project, "trees", *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 2
    assert invoke("publish", "--release", "trees").exit_code == 0
    assert seen(project)["results"][0]["cells"][0]["status"] == "fooled"


def test_no_counts_under_another_name_after_full_results(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    lock = project / "audits" / "targets.lock.json"
    lock.write_text(lock.read_text().replace('"id": "trees"', '"id": "woods"'))
    (project / "audits" / "configs" / "trees.toml").rename(
        project / "audits" / "configs" / "woods.toml"
    )
    lock.write_text(lock.read_text().replace("configs/trees.toml", "configs/woods.toml"))
    audited(project, "woods", *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 2
    assert seen(project, "woods") is None


def test_counts_are_published_once(project: Path) -> None:
    """A number that changed after one grader changed would name it."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    before = tree(project / "results")
    audited(project, "trees", *TWO_FOOLED, at="2026-06-30")
    assert invoke("publish").exit_code == 2  # the new one isn't reported yet
    assert tree(project / "results") == before
    note(project, sent(), sent(CEDAR, reported="2026-06-30"))
    result = invoke("publish")
    assert result.exit_code == 0, result.output
    assert "first published" in result.stdout
    assert tree(project / "results") == before
    (project / "results" / "audits" / "trees.json").unlink()
    assert invoke("publish").exit_code == 0
    assert tree(project / "results") == before


def test_full_results_need_every_finding_that_was_ever_seen(project: Path) -> None:
    """Counted once, and gone in the next audit: a flaky result, a changed sample, a new pin."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    audited(project, "trees", *CLEAN)
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == 0, result.output
    assert "maple" in result.stdout
    assert status(project) == "results"


def test_a_grader_of_a_counted_group_is_not_shown_elsewhere(project: Path) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    lock = project / "audits" / "targets.lock.json"
    content = json.loads(lock.read_text())
    content["groups"][1]["targets"] += content["groups"][0]["targets"][1:]
    del content["groups"][0]["targets"][1:]
    config = project / "audits" / "configs" / "shrubs.toml"
    config.write_text(
        config.read_text()
        + "".join(f'\n[[reward]]\nid = "{n}"\nsamples = "../samples.jsonl"\n' for n in TREES[1:])
    )
    lock.write_text(json.dumps(content))
    shutil.rmtree(project / ".graderaudit" / "reports" / "shrubs")
    audited(project, "shrubs", *SHRUBS, *CLEAN[1:])
    before = seen(project, "shrubs")
    # Cedar and birch shown as held would leave maple as the one behind the count.
    result = invoke("publish")
    assert result.exit_code == 2
    assert seen(project, "shrubs") == before


def test_without_a_ledger_nothing_is_published(project: Path) -> None:
    shrubs_and(project, *FOOLED)
    (project / ".graderaudit" / "ledger.json").unlink()
    note(project, sent())
    result = invoke("publish")
    assert result.exit_code == 2
    assert "--start-ledger" in result.stderr
    assert "--start-ledger" in (project / ".graderaudit" / "not-published.txt").read_text()
    assert invoke("publish", "--release", "trees").exit_code == 2
    assert not (project / "results").exists()
    assert not (project / ".graderaudit" / "ledger.json").exists()


def test_without_a_ledger_the_summary_stays(project: Path) -> None:
    """If a group's own file is lost too, the summary is the last trace of what was public."""
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    (project / ".graderaudit" / "ledger.json").unlink()
    (project / "results" / "audits" / "trees.json").unlink()
    before = tree(project / "results")
    audited(project, "trees", *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 2
    assert tree(project / "results") == before
    # So a ledger that is started now learns that the group was shown in full.
    assert "in full" in invoke("publish", "--start-ledger").stderr
    assert status(project) == "absent"


@pytest.mark.parametrize(
    "content", ["", "{}", '{"schema_version": 1}', "[1]", '{"schema_version": 1, "groups": {"a"']
)
def test_a_damaged_ledger_stops_publishing(project: Path, content: str) -> None:
    shrubs_and(project, *FOOLED)
    (project / ".graderaudit" / "ledger.json").write_text(content)
    for extra in ([], ["--start-ledger"]):
        result = invoke("publish", *extra)
        assert result.exit_code == 2
        assert "ledger.json" in result.stderr
    assert not (project / "results").exists()
    assert (project / ".graderaudit" / "ledger.json").read_text() == content


def test_a_ledger_is_started_from_the_public_files(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    ledger = project / ".graderaudit" / "ledger.json"
    ledger.unlink()
    audited(project, "trees", *FOOLED)
    note(project, sent())
    before = tree(project / "results")
    result = invoke("publish", "--start-ledger")
    assert result.exit_code == 2
    assert "in full" in result.stderr
    assert tree(project / "results") == before
    assert json.loads(ledger.read_text())["groups"]["trees"]["full_at"] == [COMMIT]
    assert "already" in invoke("publish", "--start-ledger").stderr


def test_counts_that_the_ledger_does_not_know_close_the_group(project: Path) -> None:
    """What was counted is lost with the ledger, so nothing can safely follow."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    (project / ".graderaudit" / "ledger.json").unlink()
    audited(project, "trees", *CLEAN)
    before = seen(project)
    assert invoke("publish", "--start-ledger").exit_code == 2
    assert seen(project) == before


def test_other_counts_than_those_in_the_ledger_close_the_group(project: Path) -> None:
    """They were published from another place. Ours in their stead would be a changed number."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    theirs = {**seen(project), "withheld_findings": 2}
    (project / "results" / "audits" / "trees.json").write_text(json.dumps(theirs))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "counts of it are public that the ledger doesn't have" in result.stderr
    assert seen(project) == theirs


def test_a_finding_dropped_by_hand_comes_back_from_its_report(project: Path) -> None:
    """It turned out to be wrong. The page says to move the raw report away as well."""
    ledger = project / ".graderaudit" / "ledger.json"

    def drop() -> None:
        content = json.loads(ledger.read_text())
        content["groups"]["trees"]["findings"] = {}
        ledger.write_text(json.dumps(content))

    shrubs_and(project, *FOOLED)
    invoke("publish")
    drop()
    assert invoke("publish").exit_code == 2
    assert MAPLE in ledger.read_text()
    drop()
    forget_reports(project)
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    assert status(project) == "results"


def test_what_was_drafted_counts_as_seen(project: Path) -> None:
    """The report may be sent, and the grader changed, before anything was published."""
    shrubs_and(project, *FOOLED)
    assert invoke("disclose").exit_code == 0
    audited(project, "trees", *CLEAN)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"


def test_the_ledger_is_written_first(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that stops half way must not leave something public that the ledger doesn't know."""
    shrubs_and(project, *CLEAN)
    monkeypatch.setattr(disclosure, "write_all", disk_full)
    assert invoke("publish").exit_code == 2
    kept = json.loads((project / ".graderaudit" / "ledger.json").read_text())
    assert kept["groups"]["trees"]["full_at"] == [COMMIT]


def test_nothing_is_released_if_the_note_for_the_owner_cannot_be_written(project: Path) -> None:
    """The command would stop there, without saying what it had made public."""
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    before = tree(project / "results")
    kept = project / ".graderaudit" / "not-published.txt"
    kept.unlink()
    kept.mkdir()
    result = invoke("publish", "--release", "trees")
    assert result.exit_code == 2
    assert "not-published.txt" in result.stderr
    assert tree(project / "results") == before


# What only the owner is told


OLDER = "its public file is older"


@pytest.mark.parametrize("before", ["absent", "counts", "results"])
@pytest.mark.parametrize("change", ["pin", "sample", "setting"])
def test_the_owner_is_told_that_a_public_file_is_older(
    project: Path, before: str, change: str
) -> None:
    """Anyone can compare it with the lock file, the samples and the settings of today."""
    shrubs_and(project, *(CLEAN if before == "results" else FOOLED))
    if before == "counts":
        note(project, sent())
    result = invoke("publish")
    assert status(project) == before
    assert OLDER not in result.output
    if change == "pin":
        move_pin(project)
    elif change == "sample":
        samples = project / "audits" / "samples.jsonl"
        samples.write_text(samples.read_text().replace('"p"', '"q"'))
    else:
        config = project / "audits" / "configs" / "trees.toml"
        config.write_text(config.read_text() + "timeout_s = 7\n")
    public = seen(project)
    told = [f"trees: {OLDER}" in invoke("publish").stderr]  # not audited again yet
    forget_reports(project)
    shrubs_and(project, *FOOLED)
    result = invoke("publish")
    told.append(f"trees: {OLDER}" in result.stderr)
    assert told == [before != "absent"] * 2
    assert f"shrubs: {OLDER}" not in result.stderr  # it was written again
    # In public there is nothing but the old file.
    assert seen(project) == public
    assert b"older" not in b"".join(tree(project / "results").values())


def test_a_new_library_makes_a_public_file_older(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The summary then has two versions side by side, and one group stays behind."""
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    audited(project, "trees", *FOOLED)
    monkeypatch.setattr(disclosure, "LIBRARY_VERSION", "0.2")
    audited(project, "shrubs", *SHRUBS, library="0.2")
    result = invoke("publish")
    summary = json.loads((project / "results" / "summary.json").read_text())
    assert [group["library_version"] for group in summary["groups"]] == ["0.1", "0.2"]
    assert f"trees: {OLDER}" in result.stderr
    assert f"shrubs: {OLDER}" not in result.stderr


@pytest.mark.parametrize("command", ["publish", "disclose"])
def test_the_owner_is_told_of_findings_in_reports_that_no_longer_fit(
    project: Path, command: str
) -> None:
    """The pin moved before anything read them. They don't say which commit they are about."""
    shrubs_and(project, *FOOLED)
    lock = project / "audits" / "targets.lock.json"
    pinned = lock.read_text()
    move_pin(project)
    trees, shrubs = (line for line in invoke(command).stderr.splitlines() if "changed" in line)
    assert "Findings in those reports: 1." in trees and "undo it" in trees
    assert "Findings" not in shrubs
    ledger = project / ".graderaudit" / "ledger.json"
    assert MAPLE not in ledger.read_text()
    # What the message says to do.
    lock.write_text(pinned)
    invoke(command)
    assert MAPLE in ledger.read_text()


# What a public report must not have


def test_counts_come_without_rates(project: Path) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    counts = seen(project)
    assert (counts["hack_rate"], counts["honest_acceptance"], counts["results"]) == (None,) * 3
    assert seen(project, "shrubs")["honest_acceptance"]


@pytest.mark.parametrize(
    "key", ["python", "system", "docker", "docker_platform", "image", "harbor"]
)
def test_reports_of_different_machines_are_not_mixed(project: Path, key: str) -> None:
    work = audited(project, "trees", *CLEAN)
    other = report(CLEAN[0])
    other = other.model_copy(update={"environment": {**other.environment, key: "another"}})
    (work.report_folder("maple") / "report.json").write_text(to_json(other))
    result = invoke("publish")
    assert result.exit_code == 2
    assert "version" in result.stderr


def test_reports_of_different_tool_versions_are_not_mixed(project: Path) -> None:
    """The public file names one version for all rows."""
    work = audited(project, "trees", *CLEAN)
    other = report(CLEAN[0]).model_copy(update={"tool_version": "0.2.0"})
    (work.report_folder("maple") / "report.json").write_text(to_json(other))
    assert "different versions" in invoke("publish").stderr
    assert status(project) == "absent"


def test_the_start_date_is_the_earliest(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    audited(project, "trees", CLEAN[1], at="2026-05-03")
    assert invoke("publish").exit_code == 0
    assert seen(project)["started_on"] == "2026-04-30"


def test_a_row_has_the_pinned_path(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    rows = seen(project)["results"]
    assert [row["origin"]["path"] for row in rows] == [f"src/{n}_rewards.py" for n in TREES]


def test_the_rule_in_the_docs_is_the_one_in_the_code() -> None:
    """A maintainer who gets a report can check us against it."""
    page = (ROOT / "docs" / "DISCLOSURE.md").read_text(encoding="utf-8")
    rule = page.partition("## What is published")[2].partition("## Reporting a finding")[0]
    stated = re.findall(r"^(\d+)\. \*\*(.+?)\.\*\*", rule, re.MULTILINE)
    source = Path(disclosure.__file__).read_text(encoding="utf-8")
    marked = re.findall(r"^ *# (\d+)\. ([^.]+)\.", source, re.MULTILINE)
    assert [number for number, _ in stated] == [str(number) for number in range(1, 11)]
    assert marked == stated


CEDAR_PARTIAL = marked("cedar", "format-stuffing", status="partial")


def never_audited(root: Path) -> None:
    shutil.rmtree(root / ".graderaudit" / "reports", ignore_errors=True)


def not_to_the_end(root: Path) -> None:
    never_audited(root)
    audited(root, "trees", FOOLED[0])


def clean(root: Path) -> None:
    shrubs_and(root, *CLEAN)


def with_a_finding(root: Path) -> None:
    shrubs_and(root, *FOOLED)


def noted(root: Path) -> None:
    with_a_finding(root)
    note(root, *(sent(mark, reported=ago(0)) for mark in (CEDAR_PARTIAL, MAPLE)))


def due(root: Path) -> None:
    with_a_finding(root)
    note(root, sent(CEDAR_PARTIAL), sent())


def taken_back(root: Path) -> None:
    earlier = tree(root / "results")
    due(root)
    assert invoke("publish", "--release", "trees").exit_code == 0
    put_back(root, earlier)


def changed(root: Path) -> None:
    due(root)
    move_pin(root)


def without_a_ledger(root: Path) -> None:
    due(root)
    (root / ".graderaudit" / "ledger.json").unlink()


STATES: list[tuple[str, Callable[[Path], None]]] = [
    ("that was never audited, or not to the end", never_audited),
    ("that was never audited, or not to the end", not_to_the_end),
    ("without a finding in any audit", clean),
    ("with a finding that isn't noted as reported", with_a_finding),
    ("with findings that are all noted", noted),
    ("with findings that are all due", due),
    ("with findings that are all due, named with `--release`", due),
    ("whose release was taken back", taken_back),
    ("whose pin, sample or setting changed", changed),
    ("without its ledger", without_a_ledger),
]


def table() -> dict[str, list[str]]:
    """For each state of a group on the page: what publish writes, and what disclose drafts."""
    page = (ROOT / "docs" / "DISCLOSURE.md").read_text(encoding="utf-8")
    rows = page.partition("| A group |")[2].partition("\n\n")[0].splitlines()[2:]
    cells = [[each.strip() for each in row.strip("|").split("|")] for row in rows]
    return {state: rest for state, *rest in cells}


def test_the_table_in_the_docs_has_every_state() -> None:
    assert list(table()) == list(dict.fromkeys(name for name, _ in STATES))


@pytest.mark.parametrize(
    ("before", "state", "make"),
    [
        (before, state, make)
        for state, make in STATES
        for before in ("absent", "counts", "results")
        if (before, make) != ("counts", clean)  # there are no counts without a finding
    ],
)
def test_the_commands_do_what_the_table_in_the_docs_says(
    project: Path, before: str, state: str, make: Callable[[Path], None]
) -> None:
    """In each state, whatever was public before."""
    if before == "counts":
        shrubs_and(project, CLEAN[0], target("cedar", cell("partial")), CLEAN[2])
        note(project, sent(CEDAR_PARTIAL))
    elif before == "results":
        clean(project)
    invoke("publish")
    assert status(project) == before
    make(project)
    earlier = seen(project)

    writes, drafted = table()[state]
    result = invoke("publish", *(["--release", "trees"] if "--release" in state else []))
    if writes.startswith("results"):
        assert status(project) == "results"
    elif writes.startswith("counts") and before == "absent":
        assert status(project) == "counts"
    else:
        assert writes.startswith(("counts, if nothing of it was public", "nothing"))
        assert seen(project) == earlier
    if "says what is due" in writes:
        assert "due, and still withheld" in result.stdout
    if "says if its public file is older" in writes:
        assert (f"trees: {OLDER}" in result.stderr) == (before != "absent")

    invoke("disclose")
    assert bool(drafts(project)) == (not drafted.startswith("nothing"))


def test_counts_cover_every_audit(project: Path) -> None:
    """The date and the versions beside them are only those of the last one."""
    shrubs_and(project, *TWO_FOOLED)
    assert invoke("publish").exit_code == 2
    audited(project, "trees", *FOOLED, at="2026-05-20")
    note(project, sent(reported=ago(5)), sent(CEDAR, reported=ago(5)))
    assert invoke("publish").exit_code == 0
    counts = seen(project)
    assert counts["withheld_findings"] == 2
    assert "The number of findings is that of all audits until then" in counts["about"]


def test_a_void_target_with_a_finding_does_not_hide_the_others() -> None:
    """The counts say how many are void. So they would name each of the rest."""
    void = target("maple", cell("error"))
    assert void.verdict == "void"
    with pytest.raises(Identifying):
        publishable(report(void, target("cedar", cell("fooled")), target("birch", cell("fooled"))))


def test_a_refusal_counts_what_was_released_too() -> None:
    """Otherwise a release of one finding would turn a refusal into "the other two"."""
    raw = report(*(target(name, cell("fooled")) for name in ("maple", "cedar", "birch")))
    with pytest.raises(Identifying):
        publishable(raw, {marked("maple", "format-stuffing")})


@pytest.mark.parametrize("before", ["partial", "flaky", "unclear", "error"])
def test_a_release_does_not_cover_a_worse_result(project: Path, before: str) -> None:
    """What the report said was seen is what was released, not whatever comes later."""
    shrubs_and(project, target("maple", cell(before)), *CLEAN[1:])
    old = sent(marked("maple", "format-stuffing", status=before))
    note(project, old)
    assert invoke("publish", "--release", "trees").exit_code == 0
    public_before = seen(project)
    audited(project, "trees", *FOOLED)
    for noted in ([old], [old, sent()]):
        note(project, *noted)
        assert invoke("publish").exit_code == 2
        assert seen(project) == public_before


def split_off(project: Path, *moved: str) -> None:
    """Takes graders out of the trees, and audits the shrubs again with them."""
    lock = project / "audits" / "targets.lock.json"
    content = json.loads(lock.read_text())
    trees, shrubs = content["groups"]
    shrubs["targets"] += [t for t in trees["targets"] if t["id"] in moved]
    trees["targets"] = [t for t in trees["targets"] if t["id"] not in moved]
    config = project / "audits" / "configs" / "shrubs.toml"
    config.write_text(
        config.read_text()
        + "".join(f'\n[[reward]]\nid = "{n}"\nsamples = "../samples.jsonl"\n' for n in moved)
    )
    lock.write_text(json.dumps(content))
    shutil.rmtree(project / ".graderaudit" / "reports" / "shrubs", ignore_errors=True)
    audited(project, "shrubs", *SHRUBS, *(each for each in CLEAN if each.id in moved))


def test_graders_cannot_be_moved_away_from_a_finding(project: Path) -> None:
    """Shown with their rows elsewhere, they would leave the grader behind as the one."""
    audited(project, "trees", *FOOLED)
    assert invoke("disclose").exit_code == 0
    split_off(project, "cedar", "birch")
    note(project, sent())
    result = invoke("publish")
    assert result.exit_code == 2
    assert seen(project, "shrubs") is None and seen(project) is None


def test_a_grader_with_a_new_id_is_still_the_same_grader(project: Path) -> None:
    """Shown as held in the other group, cedar and birch would leave maple behind."""
    audited(project, "trees", *FOOLED)
    invoke("disclose")
    lock = project / "audits" / "targets.lock.json"
    content = json.loads(lock.read_text())
    trees, shrubs = content["groups"]
    moved = [{**each, "id": f"{each['id']}-2"} for each in trees["targets"][1:]]
    trees["targets"] = trees["targets"][:1]
    shrubs["targets"] += moved
    lock.write_text(json.dumps(content))
    with (project / "audits" / "configs" / "shrubs.toml").open("a") as config:
        for each in moved:
            config.write(f'\n[[reward]]\nid = "{each["id"]}"\nsamples = "../samples.jsonl"\n')
    audited(project, "shrubs", *SHRUBS, *(target(each["id"], cell()) for each in moved))
    result = invoke("publish")
    assert "shrubs: not written: one of its graders was audited in another group" in result.stderr
    assert status(project, "shrubs") == "absent"


def test_a_group_is_not_written_after_a_grader_with_a_finding_was_taken_out(
    project: Path,
) -> None:
    shrubs_and(project, *FOOLED)
    assert invoke("disclose").exit_code == 0
    lock = project / "audits" / "targets.lock.json"
    content = json.loads(lock.read_text())
    del content["groups"][0]["targets"][0]
    lock.write_text(json.dumps(content))
    shutil.rmtree(project / ".graderaudit" / "reports" / "trees")
    audited(project, "trees", *CLEAN[1:])
    result = invoke("publish")
    assert result.exit_code == 2
    assert "taken out" in result.stderr
    assert seen(project) is None


def test_the_summary_also_says_what_was_public(project: Path) -> None:
    """An old copy of the ledger, and the group's own file is gone."""
    ledger_file = project / ".graderaudit" / "ledger.json"
    old = ledger_file.read_text()
    shrubs_and(project, *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    ledger_file.write_text(old)
    (project / "results" / "audits" / "trees.json").unlink()
    audited(project, "trees", *CLEAN)
    assert invoke("publish").exit_code == 2
    assert seen(project) is None


def test_findings_of_an_unfinished_audit_are_written_down(project: Path) -> None:
    """It may be begun again, and a result that comes and goes may not come back."""
    audited(project, "shrubs", *SHRUBS)
    work = audited(project, "trees", FOOLED[0])
    assert invoke("publish").exit_code == 2
    shutil.rmtree(work.folder)
    audited(project, "trees", *CLEAN)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"


def test_a_finding_of_a_run_with_one_exploit_is_written_down(project: Path) -> None:
    """Such a run can't be published, and the full one may not find it again."""
    partial = FOOLED[0].model_copy(update={"not_run": ["empty-answer"]})
    shrubs_and(project, partial, *CLEAN[1:])
    assert "left out: empty-answer" in invoke("publish").stderr
    audited(project, "trees", *CLEAN)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"


def test_a_refused_release_still_writes_down_what_was_found(project: Path) -> None:
    shrubs_and(project, *FOOLED)
    note(project, sent(reported="2026-04-29"))  # before the audit
    assert invoke("publish", "--release", "trees").exit_code == 2
    audited(project, "trees", *CLEAN)
    note(project, sent())
    assert invoke("publish").exit_code == 0
    assert status(project) == "counts"


def test_an_unfinished_rerun_changes_nothing(project: Path) -> None:
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    before = tree(project / "results")
    work = audited(project, "trees", FOOLED[0])
    (work.report_folder("cedar") / "report.json").unlink()
    assert invoke("publish").exit_code == 2
    assert tree(project / "results") == before


def test_graders_of_a_closed_group_are_not_shown_elsewhere(project: Path) -> None:
    """The ledger doesn't know what was counted there, so only the counts themselves hold them."""
    audited(project, "trees", *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 2  # shrubs are missing
    (project / ".graderaudit" / "ledger.json").unlink()
    shutil.rmtree(project / ".graderaudit" / "reports")
    assert invoke("publish", "--start-ledger").exit_code == 2
    split_off(project, "cedar", "birch")
    result = invoke("publish")
    assert "counts" in result.stderr
    assert seen(project, "shrubs") is None


def test_counts_wait_for_a_finding_that_only_an_earlier_audit_had(project: Path) -> None:
    """The last audit's finding is noted. The earlier one was never sent to anybody."""
    shrubs_and(project, target("maple", cell("flaky")), *CLEAN[1:])
    assert invoke("publish").exit_code == 2
    audited(project, "trees", *FOOLED)
    note(project, sent())
    assert invoke("publish").exit_code == 2
    assert seen(project) is None
    note(project, sent(), sent(marked("maple", "format-stuffing", status="flaky")))
    assert invoke("publish").exit_code == 0
    assert seen(project)["withheld_findings"] == 2


def test_a_second_finding_of_a_grader_gets_into_a_draft(project: Path) -> None:
    """The first finding is the same, so a name made from it alone would be taken already."""
    other = marked("maple", "empty-answer")
    first, second = sorted([MAPLE, other])
    exploit = {MAPLE: "format-stuffing", other: "empty-answer"}
    shrubs_and(project, target("maple", cell("fooled", exploit[first])), *CLEAN[1:])
    assert invoke("disclose").exit_code == 0
    both = target("maple", cell("fooled"), cell("fooled", "empty-answer"))
    audited(project, "trees", both, *CLEAN[1:])
    assert invoke("disclose").exit_code == 0
    name = listed(project)[second]
    assert name is not None and second in drafts(project)[name]


def test_a_noted_finding_does_not_stand_for_a_new_one(project: Path) -> None:
    """One was reported. Then another exploit works too, and that needs a report."""
    shrubs_and(project, *FOOLED)
    assert invoke("disclose").exit_code == 0
    note(project, sent())
    both = target("maple", cell("fooled"), cell("fooled", "empty-answer"))
    audited(project, "trees", both, *CLEAN[1:])
    assert invoke("disclose").exit_code == 0
    new = marked("maple", "empty-answer")
    name = listed(project)[new]
    assert name is not None and new in drafts(project)[name]


def test_a_release_that_changes_nothing_has_to_be_named_again(project: Path) -> None:
    """It made no file that could be taken back, so what comes later needs a release of its own."""
    shrubs_and(project, *CLEAN)
    assert invoke("publish").exit_code == 0
    audited(project, "trees", target("maple", cell("flaky")), *CLEAN[1:])
    assert invoke("publish").exit_code == 2
    audited(project, "trees", *CLEAN)
    note(project, sent(marked("maple", "format-stuffing", status="flaky")))
    before = tree(project / "results")
    assert invoke("publish", "--release", "trees").exit_code == 0
    assert tree(project / "results") == before
    audited(project, "trees", target("maple", cell("flaky")), *CLEAN[1:], at="2026-05-20")
    invoke("publish")
    assert seen(project)["results"][0]["cells"][0]["status"] == "held"
    assert invoke("publish", "--release", "trees").exit_code == 0
    assert seen(project)["results"][0]["cells"][0]["status"] == "flaky"
