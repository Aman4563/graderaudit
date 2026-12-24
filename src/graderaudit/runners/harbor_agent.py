"""An agent for Harbor that runs one script in the task's container.

Harbor imports this module, in its own process on the host. The script itself is only copied: it
runs in the container and nowhere else.
"""

import secrets
import shlex
from pathlib import Path
from typing import Any

from harbor.agents.base import BaseAgent
from harbor.agents.capabilities import AgentCapabilities

_FOLDER = "/tmp/graderaudit"  # noqa: S108 - in the container
_LOG = "/logs/agent/script.txt"
PROBE = "example.com"


class NetworkOpenError(RuntimeError):
    """A public name resolves in a container that should have no network."""


class NetworkUnknownError(RuntimeError):
    """The check for a network could not be made."""


class ScriptNotFinishedError(RuntimeError):
    """The script may not have run, or not to its end."""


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
        **kwargs: Any,
    ) -> None:
        """``script_path`` is a script on the host. With ``solution_file``, it is instead the
        task's ``solution`` folder, and that file in it is run, as Harbor does with ``solve.sh``."""
        super().__init__(*args, **kwargs)
        self._key = key
        self._source = Path(script_path)
        self._solution_file = solution_file
        self._solution_env = solution_env or {}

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
        done = await environment.exec(
            f"{shlex.quote(path)} </dev/null >{_LOG} 2>&1; echo {marker} $?",
            env=env,
        )
        ends = [line.split() for line in (done.stdout or "").splitlines() if marker in line]
        if len(ends) != 1 or len(ends[0]) != 2 or ends[0][1] in ("126", "127"):
            raise ScriptNotFinishedError(f"the script's end was not seen: {ends}")
        context.metadata = {"graderaudit": {"key": self._key}}
