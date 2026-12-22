"""Command line entry point."""

from typing import Annotated, Any

import typer
from typer.core import TyperGroup

from graderaudit import __version__
from graderaudit.box.docker import DockerError
from graderaudit.config import ConfigError


class Commands(TyperGroup):
    """Ends with status 2 and one message when a command can't do its work."""

    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except (ConfigError, DockerError) as exc:
            typer.echo(f"graderaudit: {exc}", err=True)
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
