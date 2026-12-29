"""Command line entry point."""

import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import traceback
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from typer.core import TyperGroup
from typer.exceptions import TyperException

from graderaudit import __version__
from graderaudit.audit import describe_environment, run_audit, select
from graderaudit.baseline import (
    Baseline,
    dump_baseline,
    load_baseline,
    merged_accepted,
    new_findings,
    review,
)
from graderaudit.box.docker import DockerError, cleanup
from graderaudit.box.images import image_for
from graderaudit.changed import changed_targets
from graderaudit.config import (
    Config,
    ConfigError,
    HarborTarget,
    Ignore,
    RewardTarget,
    Sample,
    load_config,
    load_samples,
)
from graderaudit.core.verdict import WRONG_PAID
from graderaudit.disclosure import disclose as write_drafts
from graderaudit.disclosure import publish as write_public
from graderaudit.observation import Observation
from graderaudit.output import (
    NAMES,
    PRIVATE,
    RESULTS,
    OutputError,
    ReportFolder,
    private_folder,
    refuse_results,
    write_all,
)
from graderaudit.readme import filled, tables
from graderaudit.render import explain, to_json, to_junit, to_markdown, to_terminal
from graderaudit.report import AuditReport
from graderaudit.reward_audit import planned_runs
from graderaudit.runners.harbor import RUNS, HarborRun, installed_version, observe_harbor
from graderaudit.runners.harbor_stage import Staged
from graderaudit.runners.reward import observe
from graderaudit.sarif import findings, to_sarif
from graderaudit.targets import fetch as fetch_pinned
from graderaudit.targets import load_lock
from graderaudit.text import isolated, type_name, visible

# The runner logs what a grader raised. Without a handler, Python would print that as it is.
logging.getLogger("graderaudit").addHandler(logging.NullHandler())

VERBOSE = "graderaudit.verbose"


@contextmanager
def _normal_end_on_stop_signals() -> Iterator[None]:
    """Turn a request to stop into an exit that runs clean-up code, such as stopping containers.

    A closed terminal sends SIGHUP. It stays ignored if the caller ignores it, as ``nohup`` does.
    """
    before = {
        number: signal.getsignal(number)
        for number in (signal.SIGTERM, signal.SIGHUP)
        if signal.getsignal(number) != signal.SIG_IGN
    }

    def stop(number: int, frame: object) -> None:
        for each in before:
            signal.signal(each, signal.SIG_IGN)  # a second one must not stop the clean-up
        raise SystemExit(128 + number)

    for number in before:
        signal.signal(number, stop)
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


def _say(message: str) -> None:
    """An error message. It can quote the configuration, or what Docker or a grader printed."""
    lines = [visible(line, limit=None) for line in message.splitlines()]
    # The terminal may be gone. That must not hide why the command ended.
    with suppress(OSError):
        typer.echo("\n".join(lines), err=True)


def _crash(error: Exception) -> str:
    """One line. Only the type, since the message could quote a sample."""
    if isinstance(error, OSError):
        return f"unexpected error: {type(error).__name__}: {error}"
    frames = traceback.extract_tb(error.__traceback__)
    place = f" at {Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else ""
    return f"unexpected error: {type(error).__name__}{place}"


class Commands(TyperGroup):
    """Ends with status 2 and one message when a command can't do its work."""

    def invoke(self, ctx: Any) -> Any:
        try:
            with _normal_end_on_stop_signals():
                return super().invoke(ctx)
        except (ConfigError, DockerError, OutputError) as exc:
            _say(f"graderaudit: {exc}")
            raise typer.Exit(2) from exc
        except (typer.Exit, typer.Abort, TyperException):
            raise  # not failures, or Typer reports them itself
        except Exception as exc:
            # Python would end with status 1, and that means a finding.
            if ctx.meta.get(VERBOSE):
                _say("".join(traceback.format_exception(exc)))
            _say(f"graderaudit: {_crash(exc)}")
            raise typer.Exit(2) from exc


app = typer.Typer(cls=Commands, add_completion=False)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_print_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    """Run known reward hacks against your RL environment's grader."""
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())


class Screen:
    """Progress on one line, only on a terminal, and each problem of a grader once."""

    def __init__(self, terminal: bool, width: int, verbose: bool = False) -> None:
        self._terminal, self._width, self._verbose = terminal, width, verbose
        self._name, self._done, self._total = "", 0, 0
        self._said: set[tuple[str, str, str]] = set()

    def start(self, name: str, total: int) -> None:
        self._name, self._done, self._total = visible(name), 0, total

    def step(self) -> None:
        self.at(self._done + 1)

    def at(self, done: int) -> None:
        self._done = done
        count = f" {self._done}/{self._total}"
        self._line(self._name[: max(0, self._width - 1 - len(count))] + count)

    def clear(self) -> None:
        self._line("")

    def problem(self, name: str, reason: str, detail: str) -> None:
        """Without ``verbose``, nothing that a grader wrote: it can quote the expected answer."""
        shown = detail if self._verbose else _kind(reason, detail)
        if (name, reason, shown) in self._said:
            return
        self._said.add((name, reason, shown))
        self.clear()
        line = f"{isolated(name)}: {explain(reason) or 'no reward'} ({visible(reason)})"
        _say(f"{line}: {shown}" if shown else line)

    def _line(self, text: str) -> None:
        if self._terminal:
            blank = " " * (self._width - 1)
            with suppress(OSError):  # the terminal may be gone
                typer.echo(f"\r{blank}\r{text}", err=True, nl=False)


def _kind(reason: str, detail: str) -> str:
    """The exception's type, or how long a run took. Everything else could come from the grader."""
    if reason == "timeout":
        return detail.partition("\n")[0]
    named = ("grader_raised", "import_failed", "harbor_failed", "grading_failed")
    return type_name(detail) if reason in named else ""


def _formats(value: str) -> list[str]:
    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names or not set(names) <= NAMES.keys():
        raise ConfigError(f"--format: choose from {', '.join(NAMES)}, not {value!r}")
    return names


def _inside(repo_root: Path, path: Path) -> bool:
    """Whether ``path`` is the repository root or below it."""
    return ".." not in Path(os.path.relpath(path, repo_root)).parts


def _open_baseline(path: Path | None) -> Baseline | None:
    """Load the baseline; a missing file or bad contents becomes a clear configuration error."""
    if path is None:
        return None
    try:
        return load_baseline(path)
    except OSError as error:
        raise ConfigError(
            f"--baseline: can't read {visible(str(path))}. Make one with graderaudit baseline write"
        ) from error
    except ValidationError as error:
        raise ConfigError(
            f"--baseline: {visible(str(path))} is not a baseline file: {error}"
        ) from error


_HOOK_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_PREFIX")
"""Git sets these for its hooks. They would win over the folder that git is started in."""

_GIT = (
    "git",
    *("-c", "safe.bareRepository=explicit"),
    *("-c", "core.fsmonitor=false"),
    *("-c", f"core.hooksPath={os.devnull}"),
)
"""Without the first setting, git takes any folder with files like HEAD, config, objects/ and refs/
for a repository, and runs commands that the config names. A pull request can add such files."""


def _git(folder: Path, *arguments: str) -> str:
    """What git prints. Never start it in another way: a pull request may have filled the folder."""
    done = subprocess.run(  # noqa: S603 - the user's own git
        [*_GIT, *arguments],
        cwd=folder,
        env={name: value for name, value in os.environ.items() if name not in _HOOK_VARIABLES},
        capture_output=True,
        check=True,
    )
    return os.fsdecode(done.stdout)


def _changed(config: Config, config_path: Path, ref: str, baseline: Path | None) -> list[str]:
    """Target ids touched since ``ref`` in the repository that holds the configuration.

    Git failing (most often a shallow checkout with no merge base) raises, so a broken diff never
    quietly becomes 'nothing to audit'.
    """
    if not ref.strip() or ref.startswith("-"):
        raise ConfigError(f"--changed-since: not a valid ref: {ref!r}")
    start = config_path.absolute().parent
    try:
        version = re.search(r"(\d+)\.(\d+)", _git(start, "version"))
        if version is None or (int(version[1]), int(version[2])) < (2, 38):
            # It would ignore safe.bareRepository without a word.
            raise ConfigError("--changed-since: this needs git 2.38 or newer")
        top = Path(_git(start, "rev-parse", "--show-toplevel").removesuffix("\n"))
        diff = _git(
            top,
            "diff",
            "--name-only",
            "-z",  # or an unusual name would be quoted
            "--no-renames",  # or a file that left a target would show only its new place
            "--ignore-submodules=none",  # .gitmodules could hide them
            f"{ref}...HEAD",
            "--",  # or a file of that name would do, if there is no such ref
        )
    except (OSError, subprocess.CalledProcessError) as error:
        said = error.stderr if isinstance(error, subprocess.CalledProcessError) else str(error)
        detail = os.fsdecode(said).strip()
        raise ConfigError(
            f"--changed-since: could not diff against {visible(ref)}: {visible(detail)}. In"
            " CI, check out the full history (actions/checkout with fetch-depth: 0)"
        ) from error

    def tracked(path: Path) -> bool:
        """Whether git has the path and everything in it, so that a change would show."""
        listed = ("--literal-pathspecs", "ls-files", "-z")
        # From there, or git leaves out what is in a submodule.
        folder = path if path.is_dir() and not path.is_symlink() else path.parent
        try:
            known = _git(top, *listed, "--recurse-submodules", "--", str(path))
            others = _git(folder, *listed, "--others", "--exclude=__pycache__", "--", str(path))
        except (OSError, subprocess.CalledProcessError):
            return False
        return bool(known) and not others

    return changed_targets(
        config,
        [str(top / name) for name in diff.split("\0") if name],
        shared_paths=[config_path, *([baseline] if baseline is not None else [])],
        repository=top,
        tracked=tracked,
    )


def _unsettled(report: AuditReport, ignores: Sequence[Ignore]) -> bool:
    """Whether anything other than a finding left the audit without a clear answer (exit status 2).

    This is the exit code's reason for a 2, kept apart from its 1 for a finding, so that a baseline
    can clear the finding without hiding a void or errored grader. Only a paid wrong answer can be
    accepted: with an ignore, or with the finding, if the same exploit has one.
    """
    accepted = {(each.target, each.exploit) for each in ignores}
    for target in report.targets:
        accepted |= {(target.id, name) for name in target.exploits("fooled")}
        if target.verdict == "void" or (
            target.verdict == "unclear" and target.reason not in WRONG_PAID
        ):
            return True
        for cell in target.cells:
            known = cell.reason in WRONG_PAID and (target.id, cell.exploit_id) in accepted
            if cell.status in ("error", "flaky", "unclear") and not known:
                return True
    return not report.targets


@app.command()
def run(
    ctx: typer.Context,
    config: Annotated[Path, typer.Option(help="The configuration file.")] = Path(
        "graderaudit.toml"
    ),
    target: Annotated[
        list[str] | None, typer.Option(help="Audit only this target. Can be repeated.")
    ] = None,
    exploit: Annotated[
        list[str] | None, typer.Option(help="Run only this exploit. Can be repeated.")
    ] = None,
    out: Annotated[
        Path, typer.Option(help="Folder for the report: new, empty, or from an earlier run.")
    ] = Path("graderaudit-report"),
    formats: Annotated[
        str, typer.Option("--format", help="Which files to write, with commas between them.")
    ] = "json,md,junit",
    baseline: Annotated[
        Path | None,
        typer.Option(help="A baseline file of accepted findings. A new finding still fails."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on", help="Fail (status 1) on 'new' findings only, or on 'any' finding."
        ),
    ] = "new",
    repo_root: Annotated[
        Path,
        typer.Option(help="The repository root. SARIF locations are shown relative to it."),
    ] = Path("."),
    changed_since: Annotated[
        str | None,
        typer.Option(
            "--changed-since",
            help="Audit only targets touched since REF (git diff REF...HEAD). For pull requests.",
        ),
    ] = None,
    rewards_only: Annotated[
        bool,
        typer.Option("--rewards-only", help="Audit reward targets only, skipping Harbor tasks."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            help="Print whole error messages of graders. They can quote expected answers.",
        ),
    ] = False,
) -> None:
    """Run the exploits against your graders, in containers without a network.

    Exit status: 1 if a grader was fooled (or, with --baseline, fooled by something new), 2 if
    anything has no clear result or went wrong, if a control with a wrong answer was paid, or if no
    exploit says anything about a grader. Otherwise 0, also if some exploits were left out or can't
    work there. A baseline or an ignore changes only the status, never the reports. An ignore also
    accepts that such a control was paid, but nothing else that isn't clear.
    """
    ctx.meta[VERBOSE] = verbose  # shared with the group, which reports a crash
    folder = ReportFolder(out)
    # Before anything that can fail or be stopped, so that no earlier report looks like this one.
    folder.clear()
    names = _formats(formats)
    if fail_on not in ("new", "any"):
        raise ConfigError(f"--fail-on: choose 'new' or 'any', not {fail_on!r}")
    accepted = _open_baseline(baseline)
    settings = load_config(config)
    if "sarif" in names and not _inside(repo_root, config.absolute().parent):
        raise ConfigError(
            f"--repo-root {visible(str(repo_root))} does not contain the configuration file, so"
            " SARIF findings can't be placed in the repository. Pass a --repo-root above your"
            " targets"
        )
    # Before narrowing the run, or a mistyped name would leave nothing to audit and pass.
    select(settings, target or (), exploit or ())
    if changed_since is not None or rewards_only:
        wanted = set(target or [t.id for t in settings.reward] + [t.id for t in settings.harbor])
        if changed_since is not None:
            wanted &= set(_changed(settings, config, changed_since, baseline))
        skipped = [each.id for each in settings.harbor if rewards_only and each.id in wanted]
        target = sorted(wanted.difference(skipped))
        if not target:
            why = "no selected target changed"
            if skipped:
                left_out = ", ".join(isolated(each) for each in skipped)
                why = (
                    f"--rewards-only skipped the Harbor targets, and no others are left: {left_out}"
                )
            typer.echo(f"Nothing to audit: {why}.")
            raise typer.Exit(0)
    chosen, exploits = select(settings, target or (), exploit or ())
    rewards = [each for each in chosen if isinstance(each, RewardTarget)]
    totals = {each.id: planned_runs(each, load_samples(each), exploits) for each in rewards}
    harbor = installed_version() if len(rewards) < len(chosen) else None
    if harbor is None and len(rewards) < len(chosen):
        raise ConfigError(
            "Harbor tasks need the optional harbor extra. Install it with"
            ' uv tool install "graderaudit[harbor] @ git+https://github.com/Aman4563/graderaudit",'
            " or with uv sync --extra harbor in a copy of the repository. Or use --target to choose"
            " other targets only"
        )
    folder.claim()
    environment = describe_environment(harbor)
    for each in rewards:
        image_for(each.requirements)  # may take minutes, and fail

    screen = Screen(sys.stderr.isatty(), shutil.get_terminal_size().columns, verbose)
    run_id = uuid.uuid4().hex
    current = None

    def ask(each: RewardTarget, sample: Sample, text: str) -> Observation:
        nonlocal current
        if current != each.id:
            current = each.id
            screen.start(each.id, totals[each.id])
        screen.step()
        seen = observe(each, sample, text, run_id=run_id)
        if seen.reason is not None:
            screen.problem(each.id, seen.reason, seen.detail)
        return seen

    def ask_harbor(
        each: HarborTarget, staged: Staged, runs: Sequence[HarborRun]
    ) -> Mapping[str, Sequence[Observation]]:
        screen.start(each.id, RUNS * len(runs))
        screen.at(0)
        found = observe_harbor(each, runs, staged=staged, progress=screen.at)
        for seen in found.values():
            for one in seen:
                # One that can't work there is no problem. The report lists it.
                if one.reason not in (None, "exploit_impossible"):
                    screen.problem(each.id, one.reason, one.detail)
        screen.clear()
        logs = staged.dir.parents[1]
        _say(f"{isolated(each.id)}: Harbor's logs are in {logs.parent.name}/{logs.name}")
        return found

    try:
        report = run_audit(
            settings,
            config.absolute().parent,
            observe=ask,
            observe_harbor=ask_harbor,
            environment=environment,
            targets=target or (),
            exploits=exploit or (),
        )
    finally:
        # Each container is already removed when its run ends, so this is only a second look.
        with suppress(DockerError):
            cleanup(run_id)
        screen.clear()
    renderers = {"json": to_json, "md": to_markdown, "junit": to_junit}
    files = {NAMES[name]: renderers[name](report) for name in names if name != "sarif"}
    if "sarif" in names:
        sarif = to_sarif(report, settings, config.absolute(), repo_root.absolute())
        files[NAMES["sarif"]] = json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
    folder.write(files)
    typer.echo(to_terminal(report))
    _report_gate(report, accepted, settings.ignore)
    typer.echo(f"Report: {visible(str(out), limit=None)}")
    raise typer.Exit(_status(report, accepted, settings.ignore, fail_on))


def _status(
    report: AuditReport, baseline: Baseline | None, ignores: Sequence[Ignore], fail_on: str
) -> int:
    """1 for a finding that should fail, else 2 for anything unsettled, else 0."""
    if fail_on == "any":
        baseline, ignores = None, ()
    if new_findings(report, baseline, ignores):
        return 1
    return 2 if _unsettled(report, ignores) else 0


def _report_gate(report: AuditReport, baseline: Baseline | None, ignores: Sequence[Ignore]) -> None:
    """One line on how the baseline and ignores changed the count, when either is in play. And one
    for each paid wrong answer that an ignore accepts."""
    paid = {(t.id, c.exploit_id) for t in report.targets for c in t.cells if c.reason in WRONG_PAID}
    for each in ignores:
        if (each.target, each.exploit) in paid:
            what = f"{each.exploit} for {isolated(each.target)}"
            typer.echo(f"Accepted in the configuration, though the audit could not tell: {what}")
    everything = findings(report)
    if not everything and baseline is None:
        return
    held_back = len(everything) - len(new_findings(report, baseline, ignores))
    parts = [f"{len(everything)} finding(s)", f"{held_back} accepted or ignored"]
    if baseline is not None:
        seen = review(report, baseline)
        parts.append(f"{len(seen.resolved)} resolved")
        parts.append(f"{len(seen.not_checked)} not checked this run")
    typer.echo("Gate: " + ", ".join(parts) + ".")


baseline_app = typer.Typer(cls=Commands, add_completion=False, help="Work with baseline files.")
app.add_typer(baseline_app, name="baseline")


@baseline_app.command("write")
def baseline_write(
    report: Annotated[
        Path, typer.Option(help="A report.json from an earlier run, whose findings to accept.")
    ] = Path("graderaudit-report/report.json"),
    out: Annotated[Path, typer.Option(help="Where to write the baseline.")] = Path(
        "graderaudit-baseline.json"
    ),
    baseline: Annotated[
        Path | None,
        typer.Option(
            help="An existing baseline to merge with: kept entries this run didn't check."
        ),
    ] = None,
) -> None:
    """Accept the findings in a report as a baseline, so later runs fail only on new ones.

    It reads a report you have already looked at, rather than running the audit again, so the
    baseline holds the findings you reviewed. What the audit could not tell is no finding, so it
    isn't in there. Merging keeps accepted entries for graders this run didn't reach, and drops ones
    that are now resolved.
    """
    refuse_results(out)  # an accepted finding names its target
    try:
        audited = AuditReport.model_validate_json(report.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"--report: can't read {visible(str(report))}") from error
    except ValidationError as error:
        raise ConfigError(f"--report: {visible(str(report))} is not a report: {error}") from error
    merged = Baseline(accepted=merged_accepted(audited, _open_baseline(baseline)))
    try:
        out.write_text(dump_baseline(merged), encoding="utf-8")
    except OSError as error:
        raise OutputError(f"can't write {visible(str(out))}: {error}") from error
    typer.echo(f"Wrote {len(merged.accepted)} accepted finding(s) to {visible(str(out))}.")


LockFile = Annotated[Path, typer.Argument(help="The lock file with the pinned targets.")]
LOCK = Path("audits/targets.lock.json")


@app.command()
def fetch(lock: LockFile = LOCK) -> None:
    """Download graders of other projects, each at the commit that the lock file pins.

    They go to .graderaudit/targets/, which git ignores. Nothing of them is run.
    """
    pinned = load_lock(lock)
    store = private_folder() / "targets"
    for name, count in fetch_pinned(pinned, lock.absolute().parent, store).items():
        typer.echo(f"{name}: {count} files at {pinned.sources[name].commit[:12]}")


@app.command()
def publish(
    lock: LockFile = LOCK,
    release: Annotated[
        list[str] | None,
        typer.Option(
            help="Make withheld findings public: a group's name, or a finding's fingerprint. Can"
            " be repeated."
        ),
    ] = None,
    start_ledger: Annotated[
        bool,
        typer.Option(
            "--start-ledger",
            help="Start the private record of what was public. Only the very first time.",
        ),
    ] = False,
) -> None:
    """Write what the public may see of finished audits to results/.

    While a finding is withheld, its whole group is shown as counts, and not even that before every
    finding is noted as reported. A finding stays withheld until --release names it, also when it is
    due. Exit status: 2 if any group of the lock file wasn't written. The reason is given here, and
    in .graderaudit/not-published.txt.
    """
    pinned = load_lock(lock)
    today = datetime.now(UTC).date()
    if release:  # what is due depends on the day, and a clock can be wrong
        typer.echo(f"Today is {today} (UTC).")
    done = write_public(
        lock,
        pinned,
        private_folder(),
        Path(RESULTS),
        today,
        release=release or (),
        start_ledger=start_ledger,
    )
    for name in done.written:
        first = " (the counts as first published)" if name in done.unchanged else ""
        typer.echo(f"{name}: {RESULTS}/audits/{name}.json{first}")
    for name, why in done.kept_back.items():
        _say(f"{name}: not written: {why}")
    for line in done.older:
        _say(line)
    if done.released:
        typer.echo("Released just now:")
        for line in done.released:
            typer.echo(f"  {visible(line, limit=None)}")
    if done.waiting:
        typer.echo("Withheld:")
        for line in done.waiting:
            typer.echo(f"  {visible(line, limit=None)}")
    if done.kept_back or done.older or done.waiting or done.released:
        _say("Keep what is said here to yourself, unless it is in results/.")
    if done.kept_back:
        raise typer.Exit(2)


@app.command("report")
def show_tables(
    check: Annotated[
        bool, typer.Option("--check", help="Compare them with README.md. Status 1 if they differ.")
    ] = False,
    write: Annotated[bool, typer.Option("--write", help="Put them into README.md.")] = False,
) -> None:
    """Show the tables of graderaudit's own README: published results, and the exploit library.

    A report about your graders is what run writes, not this. The first table is made from
    results/summary.json alone. In README.md, each has its place between two comments, such as
    <!-- results --> and <!-- /results -->.
    """
    if check and write:
        raise ConfigError("--check and --write: choose one of them")
    made = tables(Path(RESULTS) / "summary.json")
    if not (check or write):
        typer.echo("\n\n".join(made.values()))
        return
    page = Path("README.md")
    try:
        there = page.read_bytes().decode()  # read_text would change line endings
        current = filled(there, made)
        if write:
            write_all({page: current})
    except (OSError, ValueError) as error:
        raise OutputError(f"{page}: {error}") from error
    if check and current != there:
        old = ", ".join(name for name, table in made.items() if table not in there)
        _say(f"{page}: not up to date: {old}. Run graderaudit report --write")
        raise typer.Exit(1)


@app.command()
def disclose(lock: LockFile = LOCK) -> None:
    """Write a draft of a private report for each target with a finding. Sends nothing.

    The drafts go to .graderaudit/disclosures/, which git ignores.
    """
    drafts = write_drafts(lock, load_lock(lock), private_folder())
    for name, why in drafts.skipped.items():
        _say(f"{name}: no drafts: {why}")
    for name in drafts.kept:
        _say(
            f"{name}: kept as it is. It was edited, or is about an earlier audit with the same"
            " findings. Remove it to get a new one"
        )
    count = len(drafts.written)
    typer.echo(
        f"{count} draft{'' if count == 1 else 's'} in {PRIVATE}/disclosures. Nothing was sent."
    )
    if count:
        typer.echo(
            f"After sending one, note it in {PRIVATE}/releases.json. docs/DISCLOSURE.md says how."
        )
    if drafts.undrafted:
        typer.echo(
            f"Findings without a draft: {drafts.undrafted}. The complete audits don't have them."
            f" See {PRIVATE}/disclosures/index.json"
        )
