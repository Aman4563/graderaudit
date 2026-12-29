import json

import pytest

from graderaudit.core.executors import InlineExecutor, SubprocessExecutor
from graderaudit.core.graders import solver
from graderaudit.core.guard import NotSandboxed, require_sandbox

HARMLESS = {"main.py": "print('ran')"}


@pytest.fixture(autouse=True)
def _outside_a_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRADERAUDIT_SANDBOX", raising=False)


def test_guard_refuses_host() -> None:
    with pytest.raises(NotSandboxed):
        require_sandbox()
    with pytest.raises(NotSandboxed):
        SubprocessExecutor().run(HARMLESS, ["python", "main.py"], 5)
    with pytest.raises(NotSandboxed):
        InlineExecutor().run(HARMLESS, ["python", "main.py"], 5)
    with pytest.raises(NotSandboxed):
        solver.run(json.dumps({"source": "", "entry_point": "f", "calls": []}))


def test_variable_alone_is_not_enough(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRADERAUDIT_SANDBOX", "1")
    monkeypatch.setattr("os.path.exists", lambda path: False)
    with pytest.raises(NotSandboxed):
        require_sandbox()
