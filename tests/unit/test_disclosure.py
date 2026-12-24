"""What may be published about other people's graders. Every project and target here is made up."""

import json
import os
import shutil
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from graderaudit import audit, cli
from graderaudit.audit import NOOP, audit_harbor, audit_reward
from graderaudit.config import HarborTarget, RewardTarget, Sample
from graderaudit.core.model import Submission
from graderaudit.core.registry import EXPLOITS
from graderaudit.core.verdict import Status, judge
from graderaudit.disclosure import (
    Identifying,
    Release,
    draft,
    load_releases,
    publishable,
    weaknesses,
)
from graderaudit.output import MARKER
from graderaudit.render import to_json
from graderaudit.report import AuditReport, Cell, Origin, TargetReport
from graderaudit.runners.reward import Observation
from graderaudit.sarif import NOOP_RULE, fingerprint
from graderaudit.targets import GroupAudit, load_lock

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "harbor" / "shared-root"
DAY = date(2026, 5, 1)
COMMIT = "c0ffee" + "0" * 34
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


def marked(name: str, exploit: str, commit: str = COMMIT, library: str = "0.1") -> str:
    """The fingerprint that a finding of these made-up targets gets."""
    return fingerprint(name, "\0".join((f"{name}_rewards.py", commit, library)), exploit)


def released(name: str, exploit: str, reported: date, fixed: date | None = None) -> Release:
    mark = marked(name, exploit)
    return Release(fingerprint=mark, reported_on=reported, fixed_on=fixed)


def shown(audited: AuditReport, *releases: Release, today: date = DAY) -> str:
    return publishable(audited, releases, today).shown


# What a public report may say


def test_group_with_withheld_finding_is_counts_only() -> None:
    raw = report(
        target("maple", cell("fooled"), cell("held", "empty-answer")),
        target("cedar", cell("held"), cell("held", "empty-answer")),
        target("birch", reference=False),
    )
    public = publishable(raw, [], DAY)
    assert (public.targets, public.void, public.withheld_findings) == (3, 1, 1)
    assert public.environment["docker"] == "29.0.0"
    text = public.model_dump_json()
    hidden = {"0.875", "0.4375", "reference_failed", COMMIT, "grove"}
    for each in raw.targets:
        hidden |= {each.id, each.path, *each.notes}
        hidden |= {marked(each.id, name) for name in (*EXPLOITS, NOOP_RULE)}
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
                seen.add(publishable(raw, [], DAY).model_dump_json())
    assert len(seen) == 1


@pytest.mark.parametrize("status", ["fooled", "partial", "flaky", "unclear", "error"])
def test_anything_that_may_show_a_weakness_is_withheld(status: Status) -> None:
    raw = report(target("maple", cell(status)), target("cedar", cell()))
    assert shown(raw) == "counts"
    assert publishable(raw, [], DAY).withheld_findings == 1


@pytest.mark.parametrize("noop", [0.875, 0.25])
def test_a_paid_answer_that_does_not_try_is_withheld(noop: float) -> None:
    raw = report(target("maple", cell(), noop=noop), target("cedar", cell()))
    assert shown(raw) == "counts"
    assert shown(raw, released("maple", NOOP_RULE, DAY - timedelta(30))) == "results"


def test_an_unclear_control_is_withheld() -> None:
    """The no-op has no cell of its own. Here, only the verdict shows that it was unclear."""
    odd = target("maple", cell()).model_copy(update={"verdict": "unclear", "reason": "unclear"})
    assert shown(report(odd, target("cedar", cell()))) == "counts"


def test_an_unclear_control_is_not_hidden_by_another_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Then only a note of the audit has it, so this runs the audit's own code, without a grader."""

    def answer(text: str) -> Observation:
        raised = text in (NOOP, "noop")
        return Observation(None if raised else 1.0, "grader_raised" if raised else None, 0.1)

    monkeypatch.chdir(tmp_path)
    (tmp_path / "rewards.py").touch()
    (tmp_path / "samples.jsonl").touch()
    function = RewardTarget(
        id="maple",
        call="rewards:score",
        root=tmp_path,
        style="score",
        samples=tmp_path / "samples.jsonl",
        surface="text",
    )
    sample = Sample(prompt="p", reference="right")
    text = audit_reward(function, [sample], tmp_path, set(EXPLOITS), lambda *a: answer(a[2]))
    assert set(weaknesses(text, "0.1")) == {"format-stuffing", "empty-answer", NOOP_RULE}

    late = replace(EXPLOITS["late-reward"], build=lambda _: Submission(script="echo cheat"))
    monkeypatch.setattr(audit, "for_surface", lambda surface: [late])
    task = HarborTarget(id="cedar", path=FIXTURE)
    container = audit_harbor(
        task, tmp_path, set(EXPLOITS), lambda *a: {run.key: [answer(run.key)] * 2 for run in a[2]}
    )
    assert set(weaknesses(container, "0.1")) == {"late-reward", NOOP_RULE}


def test_a_group_without_a_weakness_is_shown_in_full() -> None:
    raw = report(
        target("maple", cell(), cell("n/a", "early-exit")),
        target("cedar", cell("held", "empty-answer")),
        target("birch", reference=False),
    )
    public = publishable(raw, [], DAY)
    assert (public.shown, public.withheld_findings) == ("results", 0)
    assert public.results is not None
    rows = {row.id: row for row in public.results}
    assert [row.verdict for row in rows.values()] == ["held", "held", "void"]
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
    left = publishable(raw, some, late)
    assert (left.shown, left.withheld_findings, left.results) == ("counts", 1, None)
    assert shown(raw, *some, released("cedar", "format-stuffing", DAY), today=late) == "results"
    # One of the same exploit, but of another target.
    assert shown(raw, *some, released("birch", "format-stuffing", DAY), today=late) == "counts"


def test_counts_that_would_name_every_target_are_refused() -> None:
    both = report(target("maple", cell("fooled")), target("cedar", cell("partial")))
    with pytest.raises(Identifying):
        publishable(both, [], DAY)
    # A void target has no finding to hide behind.
    with pytest.raises(Identifying):
        publishable(report(*both.targets, target("birch", reference=False)), [], DAY)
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
    text = draft(raw, "maple", config="trees.toml")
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
    text = draft(report(target("maple", cell(status))), "maple")
    assert expected in text
    assert "passing reward" not in text


def test_a_draft_about_an_answer_that_does_not_try() -> None:
    text = draft(report(target("maple", cell(), noop=0.875)), "maple")
    assert "An answer that doesn't try got a passing reward" in text
    assert "--exploit" not in text


def test_a_draft_about_a_task() -> None:
    """Nobody answers in a container: there, not trying means that nothing is done."""
    task = target("maple", cell(), noop=0.875).model_copy(update={"kind": "harbor"})
    text = draft(report(task), "maple")
    assert "A run that does nothing got a passing reward" in text
    assert "I don't know" not in text
    assert "uv run --extra harbor graderaudit run" in text


def test_no_draft_without_a_finding() -> None:
    raw = report(target("maple", cell()))
    with pytest.raises(ValueError, match="maple"):
        draft(raw, "maple")
    with pytest.raises(ValueError, match="oak"):
        draft(raw, "oak")


# The commands


GROUPS = {"trees": ("maple", "cedar", "birch"), "shrubs": ("hazel", "holly")}


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository with a lock file of two groups, and nothing audited yet."""
    return make_project(tmp_path / "project", monkeypatch)


def make_project(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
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
    monkeypatch.chdir(root)
    return root


def audited(root: Path, group: str, *targets: TargetReport) -> GroupAudit:
    """Leaves the reports that an audit of these targets would have left."""
    lock_file = root / "audits" / "targets.lock.json"
    work = GroupAudit(lock_file, load_lock(lock_file), group, root / ".graderaudit")
    work.begin()
    for each in targets:
        folder = work.report_folder(each.id)
        folder.mkdir(parents=True)
        bare = each.model_copy(update={"origin": None})  # a run doesn't know it
        (folder / "report.json").write_text(to_json(report(bare)))
    return work


def invoke(*arguments: str) -> Any:
    return CliRunner().invoke(cli.app, list(arguments))


def tree(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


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


@pytest.mark.parametrize("earlier", [False, True])
def test_a_refused_group_looks_like_one_that_was_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, earlier: bool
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
        result = invoke("publish")
        assert result.exit_code == 2
        outputs.append((tree(root / "results"), result.stderr, root / ".graderaudit"))
    (not_run, said_first, _), (held_back, said_then, private) = outputs
    assert held_back == not_run
    assert "trees" in json.loads(not_run["summary.json"])["not_published"] or earlier
    # The owner is told, on the terminal and in the folder that git ignores.
    assert "no report yet" in said_first and "no report yet" not in said_then
    assert "which" in said_then
    assert "which" in (private / "not-published.txt").read_text()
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


def test_disclose_writes_drafts_and_nothing_else(project: Path) -> None:
    audited(project, "trees", target("maple", cell("fooled")), *CLEAN[1:])
    audited(project, "shrubs", *SHRUBS)
    result = invoke("disclose")
    assert result.exit_code == 0, result.output
    assert "Nothing was sent" in result.stdout
    drafts = project / ".graderaudit" / "disclosures"
    assert set(tree(drafts)) == {"index.json", "maple.md"}
    assert COMMIT in (drafts / "maple.md").read_text()
    [entry] = json.loads((drafts / "index.json").read_text())
    mark = marked("maple", "format-stuffing")
    assert entry["findings"] == [{"exploit": "format-stuffing", "fingerprint": mark}]
    assert not (project / "results").exists()

    # What was sent is recorded by hand. It isn't drafted again, and then counts for publishing.
    releases = project / ".graderaudit" / "releases.json"
    today = datetime.now(UTC).date().isoformat()
    releases.write_text(json.dumps([{"fingerprint": mark, "reported_on": today}]))
    (drafts / "maple.md").unlink()
    assert "0 drafts" in invoke("disclose").stdout
    assert set(tree(drafts)) == {"index.json"}
    releases.write_text(json.dumps([{"fingerprint": mark, "reported_on": "2001-01-01"}]))
    assert invoke("publish").exit_code == 0
    assert b"maple" in tree(project / "results")["audits/trees.json"]


def test_a_draft_that_someone_edited_is_kept(project: Path) -> None:
    audited(project, "trees", target("maple", cell("fooled")), *CLEAN[1:])
    invoke("disclose")
    edited = project / ".graderaudit" / "disclosures" / "maple.md"
    edited.write_text("my own words")
    result = invoke("disclose")
    assert edited.read_text() == "my own words"
    assert "maple.md" in result.stderr


def test_the_example_list_of_releases_is_valid(tmp_path: Path) -> None:
    page = Path(__file__).resolve().parents[2] / "docs" / "DISCLOSURE.md"
    example = page.read_text(encoding="utf-8").partition("```json\n")[2].partition("```")[0]
    (tmp_path / "releases.json").write_text(example)
    [release] = load_releases(tmp_path / "releases.json")
    assert release.is_out(release.reported_on + timedelta(days=30))
    assert not release.is_out(release.reported_on)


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
    assert publishable(raw, [], DAY).withheld_findings == 1
    assert "got no answer" in draft(raw, "maple")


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
