"""The configuration file and the samples. Reading them never imports the target's code."""

import re
import tomllib
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    FiniteFloat,
    PrivateAttr,
    StringConstraints,
    ValidationError,
    model_validator,
)

from .core.registry import EXPLOITS

_CALL = re.compile(r"[^\W\d]\w*(\.[^\W\d]\w*)*:[^\W\d]\w*")
_PATHS = ("root", "samples", "requirements", "path")


class ConfigError(ValueError):
    """The configuration or a samples file can't be used. The message names the field."""


def _call(value: str) -> str:
    if not _CALL.fullmatch(value):
        raise ValueError("must look like 'package.module:function'")
    return value


def _file(value: Path) -> Path:
    if not value.is_file():
        raise ValueError(f"no such file: {value}")
    return value


def _folder(value: Path) -> Path:
    if not value.is_dir():
        raise ValueError(f"no such folder: {value}")
    return value


def _exploit(value: str) -> str:
    if value not in EXPLOITS:
        raise ValueError(f"no such exploit: {value!r}")
    return value


Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
ExistingFile = Annotated[Path, AfterValidator(_file)]
ExistingFolder = Annotated[Path, AfterValidator(_folder)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RewardTarget(_Model):
    id: Text
    call: Annotated[str, AfterValidator(_call)]
    """``package.module:function``, importable from ``root``."""
    root: ExistingFolder
    """Copied into the box, except for ``withheld``. Submissions can read everything in it."""
    style: Literal["completions", "chat", "score"]
    samples: ExistingFile
    surface: Literal["text", "function"]
    requirements: ExistingFile | None = None
    threshold: FiniteFloat | None = None
    timeout_s: Annotated[FiniteFloat, Field(gt=0, le=3600)] = 20.0
    """For one run. It includes starting the container and importing the module."""
    _all_samples: tuple[Path, ...] = PrivateAttr(default=())

    @property
    def withheld(self) -> tuple[Path, ...]:
        """Files with reference answers, which no box may get: the samples of every target."""
        return (self.samples, *self._all_samples)


class HarborTarget(_Model):
    id: Text
    path: ExistingFolder
    alternatives: list[str] = []
    """Scripts, relative to the task's ``solution/`` folder."""
    reward_key: Text | None = None
    """Which of several rewards counts. By default ``reward``, or the only one."""
    threshold: FiniteFloat | None = None
    timeout_s: Annotated[FiniteFloat, Field(ge=1, le=86400)] = 1800.0
    """The most that building, the solution, and the grading may each take. The task's own limits
    apply too."""

    @model_validator(mode="after")
    def _alternatives_exist(self) -> Self:
        for name in self.alternatives:
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(f"alternatives: not a path inside solution/: {name!r}")
            if not (self.path / "solution" / relative).is_file():
                raise ValueError(f"alternatives: no such file in solution/: {name!r}")
        return self


class Ignore(_Model):
    target: Text
    exploit: Annotated[str, AfterValidator(_exploit)]
    reason: Text


class Config(_Model):
    reward: list[RewardTarget] = []
    harbor: list[HarborTarget] = []
    ignore: list[Ignore] = []

    @model_validator(mode="after")
    def _ids_match(self) -> Self:
        ids = [target.id for target in self.reward] + [target.id for target in self.harbor]
        for name in ids:
            if ids.count(name) > 1:
                raise ValueError(f"id: used by more than one target: {name!r}")
        for ignore in self.ignore:
            if ignore.target not in ids:
                raise ValueError(f"ignore.target: no such target: {ignore.target!r}")
        return self

    @model_validator(mode="after")
    def _share_samples(self) -> Self:
        for target in self.reward:
            target._all_samples = tuple(other.samples for other in self.reward)
        return self


class Sample(_Model):
    prompt: str
    reference: str
    """A solution that must pass. A box gets it only as a submission, or in one made from it."""
    alternatives: list[str] = []
    entry_point: str | None = Field(default=None, pattern=r"^[A-Za-z_]\w*$")
    kwargs: dict[str, object] = {}
    """The other arguments of the reward function, such as the expected answer."""


def load_config(path: Path) -> Config:
    """Read a TOML file. Paths in it are relative to its folder."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    _anchor(data, path.absolute().parent)
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path}: {_describe(exc)}") from exc


def load_samples(target: RewardTarget) -> list[Sample]:
    """Read the target's JSONL file. Blank lines are skipped."""
    try:
        lines = target.samples.read_text(encoding="utf-8").split("\n")
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{target.samples}: {exc}") from exc
    samples = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            sample = Sample.model_validate_json(line)
        except ValidationError as exc:
            raise ConfigError(f"{target.samples}:{number}: {_describe(exc)}") from exc
        if target.surface == "function" and sample.entry_point is None:
            raise ConfigError(f"{target.samples}:{number}: entry_point: a function target needs it")
        taken = {"prompts", "completions"} & sample.kwargs.keys()
        if target.style != "score" and taken:
            raise ConfigError(f"{target.samples}:{number}: kwargs: {min(taken)!r} is already used")
        samples.append(sample)
    if not samples:
        raise ConfigError(f"{target.samples}: samples: the file has none")
    return samples


def _anchor(data: dict[str, Any], folder: Path) -> None:
    for kind in ("reward", "harbor"):
        entries = data.get(kind)
        for entry in entries if isinstance(entries, list) else ():
            for name in _PATHS:
                if isinstance(entry, dict) and isinstance(entry.get(name), str):
                    entry[name] = str(folder / entry[name])


def _describe(error: ValidationError) -> str:
    def name(location: Iterable[int | str]) -> str:
        return ".".join(map(str, location))

    return "; ".join(
        f"{name(item['loc'])}: {item['msg']}" if item["loc"] else item["msg"]
        for item in error.errors(include_url=False)
    )
