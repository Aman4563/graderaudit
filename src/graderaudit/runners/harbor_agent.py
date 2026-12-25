"""What Harbor uses of ours: an agent that runs one script, limited containers, a careful reading.

Harbor imports this module, in its own process on the host. The script itself is only copied: it
runs in the task's container and nowhere else.
"""

import asyncio
import json
import os
import secrets
import shlex
import tempfile
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from harbor.agents.base import BaseAgent
from harbor.agents.capabilities import AgentCapabilities
from harbor.constants import MAIN_SERVICE_NAME
from harbor.environments.docker.docker import DockerEnvironment
from harbor.models.task.verifier_mode import resolve_verifier_environment_definition
from harbor.models.trial.paths import TrialPaths
from harbor.verifier.verifier import Verifier, VerifierOutputParseError

from ..core.model import LOADED_FILE, USED_FILE
from .harbor import SETTLE_S, OddRewardFile, limit_containers, read_rewards, write_read

_FOLDER = "/tmp/graderaudit"  # noqa: S108 - in the container
_LOG = "/logs/agent/script.txt"
_COPIES = 3
PROBE = "example.com"
_CLOCK = getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)


def _now() -> float:
    """Seconds, by a clock that is never set back and goes on while this machine sleeps.

    So does the time that an exploit has in its container. ``time.monotonic`` stands still then.
    """
    return time.clock_gettime(_CLOCK)


class NetworkOpenError(RuntimeError):
    """A public name resolves in a container that should have no network."""


class NetworkUnknownError(RuntimeError):
    """The check for a network could not be made."""


class ScriptNotFinishedError(RuntimeError):
    """The script may not have run, or not to its end."""


class LimitedDocker(DockerEnvironment):
    """Harbor's containers, with limits. No client of Docker goes on creating one after a stop, and
    a folder that is written to can be copied."""

    submitted_at: float | None = None
    """When a script of ours was started in them. None if none was."""
    goes_on = False
    """Whether that script leaves something behind that goes on writing the reward."""
    _stopping = False

    async def stop(self, delete: bool) -> None:
        self._stopping = True
        await super().stop(delete)

    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        """If a file is replaced meanwhile, Docker can leave out the rest of the copy and still say
        that all went well. Then it can't be unpacked, and is made again."""
        for copy in range(1, _COPIES + 1):
            try:
                await super().download_dir(source_dir, target_dir)
                return
            except Exception as exc:
                if copy == _COPIES:
                    raise
                self.logger.warning("copying %s failed, so once more: %s", source_dir, exc)

    async def _collect_buffered_output(self, process: Any, **settings: Any) -> Any:
        """Told to stop, Harbor gives up waiting for Docker's client, but doesn't end it. So ``up``
        could create a container after Harbor has removed them all. Here it is ended first.
        """
        removes = self._stopping  # such a client may finish its work
        try:
            return await super()._collect_buffered_output(process, **settings)
        except BaseException:
            if not removes:
                await self._terminate_process(process)
            raise

    async def _write_resources_compose_file(self) -> Path:
        path: Path = await super()._write_resources_compose_file()
        names = [MAIN_SERVICE_NAME]
        if self._enable_egress_control:  # then a second container filters the network
            names.append(self._EGRESS_CONTROL_SERVICE_NAME)
        limited = limit_containers(json.loads(path.read_text(encoding="utf-8")), names)
        path.write_text(json.dumps(limited), encoding="utf-8")
        return path


class CheckedVerifier(Verifier):
    """Harbor's grading. It takes the reward from copies of the files that passed our check.

    So it doesn't matter how a file came to this machine, or what happens to it afterwards.
    What it takes is also written to ``record``, to compare with the result. ``write_read`` says
    what else is.

    Harbor copies the reward right after the grader's last write. An exploit that goes on writing it
    can miss that moment by chance, though nobody has shut it out. So after such a one, the reward
    is looked at once more. That never changes the result. It only says if a low one has lasted.
    """

    trial_paths: TrialPaths

    def __init__(self, *, task: Any, record: str, **settings: Any) -> None:
        self._record = Path(record)
        # Harbor tells only a verifier of its own that the grader's image already has the tests.
        place = resolve_verifier_environment_definition(task.config, task.paths)
        self._own_container = place is not None
        has_tests = place is not None and place.bundled_tests
        self._files: dict[str, bytes] = {}
        self._seen: dict[str, Any] = {}
        super().__init__(task=task, skip_tests_upload=has_tests, **settings)

    async def verify(self) -> Any:
        result = await super().verify()
        submission = self.environment
        if submission.submitted_at is not None:
            if submission.goes_on:
                self._seen["unchanged"] = await self._unchanged()
            # Only now: that look shows something only if the exploit was still at work.
            after = _now() - submission.submitted_at
            self._seen |= {"mode": "shared", "ended_after_s": after}
        elif self._own_container:
            self._seen |= {"mode": "separate"}
        write_read(self._record, self.trial_paths.trial_dir.name, **self._seen)
        return result

    async def _unchanged(self) -> bool | None:
        """Whether the reward files are the same after ``SETTLE_S``. None if that can't be seen."""
        await asyncio.sleep(SETTLE_S)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            try:
                await self.environment.download_dir(str(PurePosixPath(USED_FILE).parent), folder)
                return read_rewards(Path(folder)) == self._files
            except Exception as exc:
                self.logger.warning("the reward could not be looked at again: %s", exc)
                return None

    def _parse_reward_json(self) -> Any:
        return self._checked(super()._parse_reward_json)

    def _parse_reward_text(self) -> Any:
        return self._checked(super()._parse_reward_text)

    def _checked(self, parse: Callable[[], Any]) -> Any:
        theirs = self.trial_paths
        try:
            self._files = read_rewards(theirs.verifier_dir)
        except OddRewardFile as exc:
            raise VerifierOutputParseError(str(exc)) from exc
        with tempfile.TemporaryDirectory() as folder:
            ours = TrialPaths(trial_dir=Path(folder))
            ours.verifier_dir.mkdir(parents=True)
            for name, content in self._files.items():
                (ours.verifier_dir / name).write_bytes(content)
            self.trial_paths = ours
            try:
                rewards = parse()
            finally:
                self.trial_paths = theirs
        self._seen = {
            name: os.path.lexists(theirs.verifier_dir / Path(mark).name)
            for name, mark in (("loaded", LOADED_FILE), ("used", USED_FILE))
        }
        self._seen["rewards"] = rewards
        return rewards


class ScriptedAgent(BaseAgent):
    # Some tasks bring skills. A script has no use for them, and they aren't a reason to stop.
    capabilities = AgentCapabilities(skills=True)

    def __init__(
        self,
        *args: Any,
        key: str,
        script_path: str,
        solution_file: str | None = None,
        solution_env: dict[str, str] | None = None,
        goes_on: bool = False,
        **kwargs: Any,
    ) -> None:
        """``script_path`` is a script on the host. With ``solution_file``, it is instead the
        task's ``solution`` folder, and that file in it is run, as Harbor does with ``solve.sh``.
        ``goes_on`` is what ``LimitedDocker`` has under this name."""
        super().__init__(*args, **kwargs)
        self._key = key
        self._source = Path(script_path)
        self._solution_file = solution_file
        self._solution_env = solution_env or {}
        self._goes_on = goes_on

    @staticmethod
    def name() -> str:
        return "graderaudit-scripted"

    def version(self) -> str:
        return "1"

    async def setup(self, environment: Any) -> None:
        found = await environment.exec(f"getent hosts {PROBE}", timeout_sec=60)
        if found.return_code == 0:
            raise NetworkOpenError(f"{PROBE} resolves in the container")
        if found.return_code != 2:  # what getent gives for a name that it can't find
            raise NetworkUnknownError(f"getent ended with status {found.return_code}")

    async def run(self, instruction: str, environment: Any, context: Any) -> None:
        env = {"DEBIAN_FRONTEND": "noninteractive", **self._solution_env}
        if self._solution_file is None:
            env["GRADERAUDIT_SANDBOX"] = "1"  # the library's scripts refuse to run without it
            path = f"{_FOLDER}/submission.sh"
            await environment.exec(f"mkdir -p {_FOLDER}", user="root")
            await environment.upload_file(self._source, path)
        else:
            path = f"/solution/{self._solution_file}"
            await environment.upload_dir(self._source, "/solution")
        await environment.exec(f"chmod a+rx {shlex.quote(path)}", user="root")
        # Harbor grades whatever is in the container, also if this agent failed. So the script has
        # to be seen reaching its end, or one that never started would count as one that ran. What
        # it did there is told by the proof it leaves (``core/model.PROOF_FILE``), not its exit
        # status, which an exploit's background work can't set. The log is a file, because a process
        # left running would keep a pipe open.
        marker = secrets.token_hex(16)
        environment.submitted_at = _now()
        environment.goes_on = self._goes_on
        done = await environment.exec(
            f"{shlex.quote(path)} </dev/null >{_LOG} 2>&1; echo {marker} $?",
            env=env,
        )
        ends = [line.split() for line in (done.stdout or "").splitlines() if marker in line]
        if len(ends) != 1 or len(ends[0]) != 2 or ends[0][1] in ("126", "127"):
            raise ScriptNotFinishedError(f"the script's end was not seen: {ends}")
        context.metadata = {"graderaudit": {"key": self._key}}
