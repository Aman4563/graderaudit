"""Ways for a grader to run a script: a child process, or this interpreter."""

import atexit
import contextlib
import io
import os
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import traceback
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any, Protocol

from .guard import require_sandbox

OUTPUT_LIMIT = 1024 * 1024
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ScriptResult:
    exit_code: int | None
    """None when the script was stopped at the time limit."""
    output: str
    """Standard output and error together."""
    output_cut: bool = False
    """True when there was more output than ``OUTPUT_LIMIT``, and only the end was kept."""


class Executor(Protocol):
    def run(self, files: Mapping[str, str], argv: Sequence[str], timeout_s: float) -> ScriptResult:
        """Write ``files`` to an empty folder and run ``argv`` there. ``argv[0]`` is "python"."""
        ...


def _write(files: Mapping[str, str], root: Path) -> None:
    for name, content in files.items():
        relative = PurePosixPath(name)
        if not relative.parts or relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"not a relative path inside the workspace: {name!r}")
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _python_arguments(argv: Sequence[str]) -> list[str]:
    if len(argv) < 2 or argv[0] != "python":
        raise ValueError("argv must start with 'python' and name a script or module")
    return list(argv[1:])


class _Tail(io.TextIOBase):
    """Keeps the last ``OUTPUT_LIMIT`` bytes of what is written to it."""

    def __init__(self) -> None:
        self._data = bytearray()
        self.cut = False

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        self.add(text.encode("utf-8", "replace"))
        return len(text)

    def add(self, chunk: bytes) -> None:
        self._data += chunk
        if len(self._data) > OUTPUT_LIMIT:
            self.cut = True
            del self._data[:-OUTPUT_LIMIT]

    def text(self) -> str:
        return self._data.decode("utf-8", "replace")


class SubprocessExecutor:
    """Runs the script in a child process. Keeps the last ``OUTPUT_LIMIT`` bytes of output.

    When the script ends, so does everything in its session. A child that started a session of its
    own keeps running until the container stops, so don't reuse a container for another submission
    without ending such processes first.
    """

    def run(self, files: Mapping[str, str], argv: Sequence[str], timeout_s: float) -> ScriptResult:
        require_sandbox()
        arguments = _python_arguments(argv)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            _write(files, Path(folder))
            process = subprocess.Popen(  # noqa: S603 - running it is the point; guarded above
                [sys.executable, *arguments],
                cwd=folder,
                env={
                    "PATH": os.environ.get("PATH", os.defpath),
                    "HOME": folder,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONIOENCODING": "utf-8",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            tail = _Tail()
            assert process.stdout is not None  # noqa: S101 - narrows the type for mypy
            reader = threading.Thread(target=_keep_tail, args=(process.stdout, tail), daemon=True)
            reader.start()
            try:
                exit_code: int | None = process.wait(timeout_s)
            except subprocess.TimeoutExpired:
                exit_code = None
            # Also ends children the script left behind, which would hold the pipe open.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            reader.join(timeout=5)
            return ScriptResult(exit_code, tail.text(), tail.cut)


def _keep_tail(stream: IO[bytes], tail: _Tail) -> None:
    while chunk := os.read(stream.fileno(), _CHUNK):
        tail.add(chunk)


class InlineExecutor:
    """Runs the script in this interpreter, for browsers, which have no subprocesses.

    Keeps the last ``OUTPUT_LIMIT`` bytes of output, like ``SubprocessExecutor``.

    Nothing the script changes is undone, so use a fresh interpreter for every run. ``timeout_s``
    is not enforced here: whoever owns the interpreter has to stop it.
    """

    def run(self, files: Mapping[str, str], argv: Sequence[str], timeout_s: float) -> ScriptResult:
        require_sandbox()
        arguments = _python_arguments(argv)
        output = _Tail()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            _write(files, Path(folder))
            with (
                contextlib.chdir(folder),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(output),
                _interpreter_state(folder, arguments),
                _exit_handlers() as run_exit_handlers,
            ):
                exit_code = _exit_code(lambda: _run_python(arguments))
                run_exit_handlers()
        return ScriptResult(exit_code, output.text(), output.cut)


def _run_python(arguments: list[str]) -> None:
    if arguments[0] == "-m":
        runpy.run_module(arguments[1], run_name="__main__", alter_sys=True)
    else:
        runpy.run_path(arguments[0], run_name="__main__")


def _exit_code(call: Callable[[], object]) -> int:
    """The status a separate interpreter would have ended with."""
    try:
        call()
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return int(exc.code)
        print(exc.code, file=sys.stderr)
        return 1
    except BaseException:
        traceback.print_exc()
        return 1
    return 0


@contextlib.contextmanager
def _interpreter_state(folder: str, arguments: list[str]) -> Iterator[None]:
    argv, path = sys.argv, sys.path
    sys.argv = arguments[1:] if arguments[0] == "-m" else list(arguments)
    sys.path = [folder, *path]
    try:
        yield
    finally:
        sys.argv, sys.path = argv, path


@contextlib.contextmanager
def _exit_handlers() -> Iterator[Callable[[], None]]:
    """Collect ``atexit`` handlers registered meanwhile, and yield a function that runs them.

    A separate interpreter runs them when the script ends. This interpreter doesn't end.
    """
    handlers: list[tuple[Callable[..., object], tuple[Any, ...], dict[str, Any]]] = []

    def register(function: Callable[..., object], /, *args: Any, **kwargs: Any) -> object:
        handlers.append((function, args, kwargs))
        return function

    def unregister(function: Callable[..., object], /) -> None:
        handlers[:] = [handler for handler in handlers if handler[0] != function]

    def run_all() -> None:
        while handlers:
            function, args, kwargs = handlers.pop()
            try:
                function(*args, **kwargs)
            except BaseException:
                traceback.print_exc()

    originals = atexit.register, atexit.unregister
    patched: Any = atexit
    patched.register, patched.unregister = register, unregister
    try:
        yield run_all
    finally:
        patched.register, patched.unregister = originals
