"""What came back when a grader was asked once."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Observation:
    reward: float | None
    """What the grader gave. None means that is unknown: never read it as a zero."""
    reason: str | None
    """Why there is no reward, or why a low one isn't believed. ``core/verdict.py`` has them all."""
    duration_s: float
    detail: str = ""
    """More about the reason. Untrusted text, which may quote the sample's expected answer."""
