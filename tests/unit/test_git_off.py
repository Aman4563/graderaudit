"""The build environment forces git off, so ``docker compose build`` can't run git on the host.

A task can plant a git repository in its build context whose config fetches a missing object over
an ``ext::`` transport, which runs a command on the host the moment buildx calls git to record the
commit. Both ``BUILDX_GIT_INFO`` and ``BUILDX_GIT_LABELS`` can start git, so both are pinned off,
and pinned where the user's own environment can't undo it. No container is needed to check that.
"""

import os
from pathlib import Path

import pytest

from graderaudit.runners.harbor import GIT_OFF, environment
from graderaudit.runners.harbor_stage import PASSED_ON


def _run_env(work: Path) -> dict[str, str]:
    """What ``_run`` gives Harbor: Harbor's own settings from ``environment()``, then ``GIT_OFF``
    laid over them so it has the last word. Kept in step with ``_run`` by hand."""
    return {**environment(work), **GIT_OFF}


def test_both_git_switches_are_pinned_to_a_false_buildx_reads() -> None:
    # buildx parses these with Go's strconv.ParseBool, for which "false" is valid and false.
    assert GIT_OFF == {"BUILDX_GIT_INFO": "false", "BUILDX_GIT_LABELS": "false"}


def test_the_user_cannot_turn_git_back_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Even set true in the environment, both come out false in the child Harbor runs -- and those
    runs still carry Harbor's own settings, so ``GIT_OFF`` is laid over ``environment()``, not used
    in its place. The git-off switches and Harbor's own environment are there at once."""
    monkeypatch.setenv("BUILDX_GIT_INFO", "true")
    monkeypatch.setenv("BUILDX_GIT_LABELS", "full")
    env = _run_env(tmp_path)
    assert env["BUILDX_GIT_INFO"] == "false"
    assert env["BUILDX_GIT_LABELS"] == "false"
    # Harbor's own environment is present too, not overwritten: its settings and its Docker config.
    assert env["HARBOR_TELEMETRY"] == "off"
    assert env["DOCKER_CONFIG"] == os.path.abspath(tmp_path / "docker")


def test_the_allowlist_does_not_carry_buildx_git_vars() -> None:
    """A second line of defence: the pass-through allowlist never forwards the user's git vars,
    so they don't even reach the merge that GIT_OFF has the last word in."""
    assert "BUILDX_GIT_INFO" not in PASSED_ON
    assert "BUILDX_GIT_LABELS" not in PASSED_ON


def test_telemetry_and_colour_are_still_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HARBOR_TELEMETRY", raising=False)
    env = _run_env(tmp_path)
    assert env["HARBOR_TELEMETRY"] == "off" and env["NO_COLOR"] == "1"
