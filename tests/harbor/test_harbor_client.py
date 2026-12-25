"""What our part in Harbor's process relies on: Docker's client when Harbor is told to stop, which a
script plays here, and the clock.

Harbor is needed for this, but no Docker.
"""

import asyncio
import os
import signal
import sys
import time
from collections.abc import Awaitable
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.harbor

CLIENT = """\
#!/bin/sh
cd {folder}
case " $* " in
  *" up "*) echo $$ > up; exec sleep 30 ;;
  *" down "*) echo $$ > down; sleep 1; echo > removed ;;
esac
"""


@pytest.fixture
def environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    from harbor.models.task.config import EnvironmentConfig
    from harbor.models.trial.paths import TrialPaths

    from graderaudit.runners.harbor_agent import LimitedDocker

    client = tmp_path / "bin/docker"
    client.parent.mkdir()
    client.write_text(CLIENT.format(folder=tmp_path))
    client.chmod(0o755)
    monkeypatch.setenv("PATH", f"{client.parent}:/usr/bin:/bin")
    (tmp_path / "environment").mkdir()
    (tmp_path / "environment/Dockerfile").write_text("FROM scratch\n")
    return LimitedDocker(
        environment_dir=tmp_path / "environment",
        environment_name="x",
        session_id="x",
        trial_paths=TrialPaths(trial_dir=tmp_path / "trial"),
        task_env_config=EnvironmentConfig(),
    )


async def seen(path: Path) -> bool:
    """Wait for a file with something in it, 10 s at most."""
    for _ in range(200):
        if path.exists() and path.read_text():
            return True
        await asyncio.sleep(0.05)
    return False


async def cancel(work: Awaitable[object], once: Path) -> int:
    """Cancel ``work`` as soon as the client has written ``once``. Returns the client's number."""
    waiting = asyncio.ensure_future(work)
    assert await seen(once)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    return int(once.read_text())


def test_a_client_that_starts_containers_is_ended(environment: Any, tmp_path: Path) -> None:
    """Left running, it could create one after Harbor has removed them all."""

    async def start() -> bool:
        up = environment._run_docker_compose_command(["up", "--detach"])
        number = await cancel(up, tmp_path / "up")
        try:  # it has to be gone now, and not only once the loop is closed
            os.kill(number, signal.SIGKILL)
        except ProcessLookupError:
            return True
        return False

    assert asyncio.run(start())


def test_time_goes_on_while_this_machine_sleeps(monkeypatch: pytest.MonkeyPatch) -> None:
    """In its container, it does so for the exploit too. With another clock, a grading that ended
    after the exploit had stopped could look as if it had ended before."""
    from graderaudit.runners import harbor_agent

    clocks = {"linux": "CLOCK_BOOTTIME", "darwin": "CLOCK_MONOTONIC"}
    monkeypatch.setattr(time, "clock_gettime", lambda clock: clock)
    assert harbor_agent._now() == getattr(time, clocks[sys.platform])


def test_a_client_that_removes_containers_may_finish(environment: Any, tmp_path: Path) -> None:
    async def stop() -> bool:
        await cancel(environment.stop(delete=True), tmp_path / "down")
        return await seen(tmp_path / "removed")

    assert asyncio.run(stop())
