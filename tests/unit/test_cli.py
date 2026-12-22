from click import unstyle
from typer.testing import CliRunner

import graderaudit
from graderaudit.cli import app


def test_version() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == "0.1.0"
    assert graderaudit.__version__ == "0.1.0"


def test_no_arguments_shows_help() -> None:
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 0
    assert "--version" in unstyle(result.output)  # CI forces colour codes into the help text
