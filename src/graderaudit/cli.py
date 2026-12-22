"""Command line entry point."""

from typing import Annotated

import typer

from graderaudit import __version__

app = typer.Typer(add_completion=False)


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
