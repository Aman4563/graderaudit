"""Refuse to run submitted code outside a sandbox."""

import os
import sys


class NotSandboxed(RuntimeError):
    """Submitted code was about to run directly on this machine."""


def require_sandbox() -> None:
    """Raise unless this is a browser, or a container that graderaudit started."""
    if sys.platform == "emscripten":
        return
    if os.environ.get("GRADERAUDIT_SANDBOX") == "1" and os.path.exists("/.dockerenv"):
        return
    raise NotSandboxed(
        "graderaudit runs submissions only in a container it started or in a browser worker"
    )
