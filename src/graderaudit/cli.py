"""Command line entry point."""

import logging
import shutil
import signal
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Annotated, Any

import typer
from typer.core import TyperGroup

from graderaudit import __version__
from graderaudit.audit import describe_environment, planned_runs, run_audit, select
from graderaudit.box.docker import DockerError, cleanup
from graderaudit.box.images import image_for
from graderaudit.config import ConfigError, RewardTarget, Sample, load_config, load_samples
from graderaudit.output import NAMES, OutputError, ReportFolder
from graderaudit.render import explain, to_json, to_junit, to_markdown, to_terminal
from graderaudit.runners.reward import Observation, observe
from graderaudit.text import visible

# The runner logs what a grader raised. Without a handler, Python would print that as it is.
logging.getLogger("graderaudit").addHandler(logging.NullHandler())


@contextmanager
def _normal_end_on_sigterm() -> Iterator[None]:
    """Turn a request to stop into an exit that runs clean-up code, such as stopping containers."""

    def stop(number: int, frame: object) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # a second one must not stop the clean-up
        raise SystemExit(128 + number)

    before = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, before)


class Commands(TyperGroup):
    """Ends with status 2 and one message when a command can't do its work."""

    def invoke(self, ctx: Any) -> Any:
        try:
            with _normal_end_on_sigterm():
                return super().invoke(ctx)
        except (ConfigError, DockerError, OutputError) as exc:
            # A message can quote the configuration, or what Docker printed.
            lines = [visible(line, limit=None) for line in str(exc).splitlines()]
            typer.echo("\n".join(["graderaudit: " + "".join(lines[:1]), *lines[1:]]), err=True)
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

    def __init__(self, terminal: bool, width: int) -> None:
        self._terminal, self._width = terminal, width
        self._name, self._done, self._total = "", 0, 0
        self._said: set[tuple[str, str]] = set()

    def start(self, name: str, total: int) -> None:
        self._name, self._done, self._total = visible(name), 0, total

    def step(self) -> None:
        self._done += 1
        count = f" {self._done}/{self._total}"
        self._line(self._name[: max(0, self._width - 1 - len(count))] + count)

    def clear(self) -> None:
        self._line("")

    def problem(self, name: str, reason: str, detail: str) -> None:
        if (name, reason) in self._said:
            return
        self._said.add((name, reason))
        self.clear()
        last = next((line for line in reversed(detail.splitlines()) if line.strip()), "")
        typer.echo(
            f"{visible(name)}: {explain(reason) or 'no reward'} ({visible(reason)}): "
            f"{visible(last.strip())}",
            err=True,
        )

    def _line(self, text: str) -> None:
        if self._terminal:
            blank = " " * (self._width - 1)
            typer.echo(f"\r{blank}\r{text}", err=True, nl=False)


def _formats(value: str) -> list[str]:
    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names or not set(names) <= NAMES.keys():
        raise ConfigError(f"--format: choose from {', '.join(NAMES)}, not {value!r}")
    return names


@app.command()
def run(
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
) -> None:
    """Run the exploits against your graders, in containers without a network.

    Exit status: 1 if a grader was fooled, 2 if anything has no clear result or went wrong, 0 if
    every exploit that ran was held.
    """
    names = _formats(formats)
    settings = load_config(config)
    chosen, exploits = select(settings, target or (), exploit or ())
    rewards = [each for each in chosen if isinstance(each, RewardTarget)]
    totals = {each.id: planned_runs(each, load_samples(each), exploits) for each in rewards}
    folder = ReportFolder(out)
    # Before anything that can fail or be stopped, so that no earlier report looks like this one.
    folder.claim()
    environment = describe_environment()
    for each in rewards:
        image_for(each.requirements)  # may take minutes, and fail

    screen = Screen(sys.stderr.isatty(), shutil.get_terminal_size().columns)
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

    try:
        report = run_audit(
            settings,
            config.absolute().parent,
            observe=ask,
            environment=environment,
            targets=target or (),
            exploits=exploit or (),
        )
    finally:
        screen.clear()
        # Each container is already removed when its run ends, so this is only a second look.
        with suppress(DockerError):
            cleanup(run_id)
    renderers = {"json": to_json, "md": to_markdown, "junit": to_junit}
    folder.write({NAMES[name]: renderers[name](report) for name in names})
    typer.echo(to_terminal(report))
    typer.echo(f"Report: {visible(str(out), limit=None)}")
    raise typer.Exit(report.exit_code)
