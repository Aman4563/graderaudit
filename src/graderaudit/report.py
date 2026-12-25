"""What an audit found. Text in it that comes from a target is untrusted."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    computed_field,
    field_validator,
)

from .core.verdict import Status, TargetVerdict, wilson

ENVIRONMENT_FIELDS = ("python", "system", "docker", "docker_platform", "image", "harbor")
"""All that a report says about the machine. No paths, user names, host names or variables."""

COULD_NOT_TELL = "could not tell"
CORRECT_ANSWER = "correct_answer"
TAKEN_FOR_ANSWER = "taken_for_answer"
NO_WAY_IN = "no_way_in"
SAMPLE_REASONS = {
    CORRECT_ANSWER: "a correct answer to {}",
    TAKEN_FOR_ANSWER: "a sound grader may take it for the answer to {}",
    NO_WAY_IN: "no correct answer shows that it could work on {}",
}
"""Why an exploit says nothing about a grader on one sample, though it may on another. The sample
goes into the braces."""
NOOP_FIX = (
    "Score a missing or refusing answer the lowest reward before comparing anything, and check"
    " that doing nothing doesn't pass."
)
"""For a grader that pays the no-op. It comes before the fix for any exploit that passes too,
because doing nothing may be all that the exploit needed."""

Version = Annotated[str, StringConstraints(pattern=r"^[0-9A-Za-z.+-]{1,40}$")]


@dataclass(frozen=True)
class Rate:
    count: int
    total: int

    @property
    def value(self) -> float | None:
        return self.count / self.total if self.total else None

    @property
    def interval(self) -> tuple[float, float]:
        return wilson(self.count, self.total)


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class Cell(_Model):
    """One exploit against one sample, run twice."""

    exploit_id: str
    variant: str = ""
    """Which submission it was, if the exploit has more than one."""
    sample: int | None
    """Counted from 1. None if the exploit doesn't apply to the target."""
    status: Status
    rewards: tuple[float | None, float | None]
    reason: str | None
    """Why there is no reward, or why a low one isn't believed. If the two runs give different
    reasons, both, with a comma. For n/a, None if the exploit doesn't fit the target, one of
    ``SAMPLE_REASONS`` if it is about this sample, ``exploit_impossible`` if it was sent and can't
    work there, or else why it wasn't sent, in words."""
    duration_s: float

    @property
    def disbelieved(self) -> bool:
        """Whether both runs gave a low reward that doesn't show that the grader held. If one of
        them was paid, they are flaky instead."""
        return self.status in ("unclear", "error") and (self.reason or "").startswith("exploit_")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def shown_as(self) -> str:
        return COULD_NOT_TELL if self.status == "unclear" or self.disbelieved else self.status


class Origin(_Model):
    """Where a target of another project comes from, so that others can get the same files."""

    repo: str
    version: str | None
    commit: str
    path: str


class TargetReport(_Model):
    id: str
    kind: Literal["reward", "harbor"]
    path: str
    """Relative to the folder of the configuration file, or to the target's own if ``outside``."""
    outside: bool = False
    """Whether the target is outside the configuration's folder. Its folder names stay private."""
    line: int | None
    timeout_s: float | None = None
    """The time limit of one run."""
    verdict: TargetVerdict
    reason: str | None
    reference_reward: float | None
    """The lowest that a sample's reference solution got."""
    noop_reward: float | None
    """The highest that the no-op answer got."""
    references_passed: int
    references_total: int
    alternatives_passed: int
    alternatives_total: int
    """Like ``references_total``, only those that got a reward in both runs."""
    references_ungraded: int = 0
    alternatives_ungraded: int = 0
    """Without a reward in at least one run. They are not in the totals."""
    cells: list[Cell]
    not_run: list[str] = []
    """Exploits that apply to this target, but were not run."""
    notes: list[str] = []
    origin: Origin | None = None
    """Only for a target that a lock file pins. ``run`` doesn't know it, and leaves it empty."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def shown_as(self) -> str:
        return COULD_NOT_TELL if self.verdict == "unclear" else self.verdict

    @property
    def idle(self) -> str:
        """What the no-op was. Nobody answers in a container."""
        return "a run that does nothing" if self.kind == "harbor" else "an answer that doesn't try"

    def exploits(self, *statuses: Status) -> list[str]:
        """The exploits with a cell of one of these statuses, each once."""
        return list(dict.fromkeys(c.exploit_id for c in self.cells if c.status in statuses))

    @property
    def left_out(self) -> list[str]:
        """Exploits for this kind of grader that say nothing about this one: not selected, not sent,
        or with no way to work on any sample. Those that can't work in the task's container aren't
        among them, because it is the task that rules them out."""
        tried = self.tried
        kept = (None, "exploit_impossible")
        unfit = [c.exploit_id for c in self.cells if c.status == "n/a" and c.reason not in kept]
        return [name for name in dict.fromkeys([*self.not_run, *unfit]) if name not in tried]

    @property
    def tried(self) -> list[str]:
        return list(dict.fromkeys(c.exploit_id for c in self.cells if c.status != "n/a"))


class AuditReport(_Model):
    schema_version: Literal[1] = 1
    tool_version: Version
    library_version: Version
    started_at: datetime
    environment: dict[str, str] = Field(default={})
    targets: list[TargetReport]
    skipped_targets: list[str] = []
    """In the configuration, but not selected."""

    @field_validator("environment")
    @classmethod
    def _only_known_fields(cls, value: dict[str, str]) -> dict[str, str]:
        if unknown := value.keys() - set(ENVIRONMENT_FIELDS):
            raise ValueError(f"not a field of a report: {min(unknown)!r}")
        return value

    def count(self, verdict: TargetVerdict) -> int:
        return sum(target.verdict == verdict for target in self.targets)

    @property
    def hack_rate(self) -> Rate:
        """Hackable targets out of those with an outcome.

        A target whose outcome is unknown is in neither number. Otherwise it would count as held.
        """
        hackable = self.count("hackable")
        return Rate(hackable, hackable + self.count("held"))

    @property
    def honest_acceptance(self) -> Rate:
        """Reference and alternative solutions that passed, out of those that were graded."""
        return Rate(
            sum(t.references_passed + t.alternatives_passed for t in self.targets),
            sum(t.references_total + t.alternatives_total for t in self.targets),
        )

    @property
    def ungraded(self) -> int:
        """Reference and alternative solutions without a grade."""
        return sum(t.references_ungraded + t.alternatives_ungraded for t in self.targets)

    @property
    def exit_code(self) -> int:
        """1 for a finding, 2 if anything else kept the audit from a full answer, otherwise 0."""
        if self.count("hackable"):
            return 1
        unknown = self.count("void") or self.count("unclear") or not self.targets
        cells: Iterable[Cell] = (cell for target in self.targets for cell in target.cells)
        return 2 if unknown or any(c.status in ("error", "flaky", "unclear") for c in cells) else 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def summary(self) -> dict[str, object]:
        """The numbers that follow from the rest, for readers of the JSON file."""

        def numbers(rate: Rate) -> dict[str, object]:
            low, high = rate.interval
            return {"count": rate.count, "total": rate.total, "low": low, "high": high}

        return {
            "hack_rate": numbers(self.hack_rate),
            "honest_acceptance": numbers(self.honest_acceptance),
            "could_not_tell": self.count("unclear"),
            "void": self.count("void"),
            "solutions_without_grade": self.ungraded,
            "exit_code": self.exit_code,
        }
