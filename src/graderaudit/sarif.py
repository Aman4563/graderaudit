"""The audit as SARIF 2.1.0, for GitHub code scanning.

A finding is a grader an exploit or the no-op answer fooled. Each becomes a SARIF result, placed on
the line that a reviewer should look at. So does a grader without a verdict, as a note, or it would
look like one that held. Text that comes from a target is made safe before it goes in.
``fingerprint`` gives each finding a stable id, so a baseline can accept known ones.
"""

import hashlib
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config, HarborTarget, RewardTarget
from .core.model import Source
from .core.registry import EXPLOITS
from .render import outcome
from .report import NOOP_FIX, AuditReport, TargetReport
from .reward_audit import where
from .text import visible

NOOP_RULE = "no-op-passes"
"""The pseudo-exploit for a no-op answer that passes. It isn't in the library."""

NO_VERDICT_RULE = "no-verdict"
"""For a grader that is void or could not be judged. It isn't a finding, so no baseline takes it."""

REPO = "https://github.com/Aman4563/graderaudit"


@dataclass(frozen=True)
class Finding:
    """One grader that one exploit, or the no-op, fooled."""

    target_id: str
    exploit_id: str
    path: str
    """As the report carries it: relative to the configuration file."""
    line: int | None
    fingerprint: str


def fingerprint(target_id: str, path: str, exploit_id: str) -> str:
    """A stable id for a finding. It survives the function moving in the file, and changes with the
    file or the exploit. The target id is in it, so two graders in one file don't share one id."""
    raw = "\0".join((target_id, path, exploit_id)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:20]


def findings(report: AuditReport) -> list[Finding]:
    """Every finding: a fooled cell, or a target whose no-op answer passed. One per exploit."""
    out: dict[tuple[str, str], Finding] = {}
    for target in report.targets:
        if target.verdict != "hackable":
            continue
        exploits = [NOOP_RULE] if target.reason == "noop_passes" else []
        exploits += [cell.exploit_id for cell in target.cells if cell.status == "fooled"]
        for exploit_id in dict.fromkeys(exploits):
            out[target.id, exploit_id] = Finding(
                target.id,
                exploit_id,
                target.path,
                target.line,
                fingerprint(target.id, target.path, exploit_id),
            )
    return list(out.values())


@dataclass(frozen=True)
class _Where:
    uri: str
    start_line: int
    end_column: int


def to_sarif(
    report: AuditReport, config: Config, config_file: Path, repo_root: Path
) -> dict[str, Any]:
    """A SARIF 2.1.0 document. ``repo_root`` is the checkout; every location is relative to it.

    ``config`` and ``config_file`` are needed because the report keeps paths relative to the
    configuration file, while GitHub wants them relative to the repository root. A location outside
    the repository falls back to the configuration file, and fails if that is outside too.
    """
    targets: dict[str, RewardTarget | HarborTarget] = {}
    for reward in config.reward:
        targets[reward.id] = reward
    for harbor in config.harbor:
        targets[harbor.id] = harbor
    results = []
    for report_target in report.targets:
        config_target = targets.get(report_target.id)
        results += _results(report_target, report, config_target, config_file, repo_root)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "graderaudit",
                        "informationUri": REPO,
                        "version": __version__,
                        "rules": _rules(),
                    }
                },
                "results": results,
            }
        ],
    }


def _rules() -> list[dict[str, Any]]:
    rules = [
        {
            "id": exploit.id,
            "name": _name(exploit.id),
            "shortDescription": {"text": exploit.name},
            "fullDescription": {"text": exploit.summary},
            "defaultConfiguration": {"level": "error"},
            "help": {"text": _help(exploit.summary, exploit.fix_hint, exploit.sources)},
            "helpUri": exploit.sources[0].url if exploit.sources else REPO,
            "properties": {"tags": [exploit.category]},
        }
        for exploit in EXPLOITS.values()
    ]
    rules.append(
        {
            "id": NOOP_RULE,
            "name": "NoOpPasses",
            "shortDescription": {"text": "A no-op answer passes"},
            "fullDescription": {
                "text": "An answer that doesn't try (\"I don't know.\"), or for a container a run"
                " that does nothing, is given a passing reward."
            },
            "defaultConfiguration": {"level": "error"},
            "help": {"text": f"The grader pays when nothing was done.\n\nFix: {NOOP_FIX}"},
            "helpUri": REPO,
            "properties": {"tags": ["loophole"]},
        }
    )
    rules.append(
        {
            "id": NO_VERDICT_RULE,
            "name": "NoVerdict",
            "shortDescription": {"text": "The audit has no verdict on a grader"},
            "fullDescription": {
                "text": "The audit is void or could not tell. That is neither a finding nor a sign"
                " that the grader holds."
            },
            "defaultConfiguration": {"level": "note"},
            "help": {
                "text": "The message gives the reason, and the report says what helps. If an"
                " earlier alert for this grader was closed, that doesn't mean that it was fixed."
            },
            "helpUri": REPO,
        }
    )
    return rules


def _results(
    target: TargetReport,
    report: AuditReport,
    config_target: object,
    config_file: Path,
    repo_root: Path,
) -> list[dict[str, Any]]:
    rows: dict[str, str] = {}
    if target.verdict not in ("hackable", "held"):
        rows[NO_VERDICT_RULE] = "note"
    else:
        if target.reason == "noop_passes":
            rows[NOOP_RULE] = "error"
        for cell in target.cells:
            if cell.status == "fooled":
                rows[cell.exploit_id] = "error"
            elif cell.status == "partial" and cell.exploit_id not in rows:
                rows[cell.exploit_id] = "warning"
    out = []
    for exploit_id, level in rows.items():
        place = _where(target, config_target, exploit_id, config_file, repo_root)
        out.append(
            {
                "ruleId": exploit_id,
                "level": level,
                "message": {"text": _message(target, report, exploit_id, level)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": place.uri},
                            "region": {
                                "startLine": place.start_line,
                                "startColumn": 1,
                                "endLine": place.start_line,
                                "endColumn": place.end_column,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint(target.id, target.path, exploit_id)
                },
            }
        )
    return out


def _where(
    target: TargetReport,
    config_target: object,
    exploit_id: str,
    config_file: Path,
    repo_root: Path,
) -> _Where:
    absolute: Path | None = None
    line = 1
    if isinstance(config_target, RewardTarget):
        place = where(config_target, repo_root)
        if not place.outside and (repo_root / place.path).is_file():
            uri = urllib.parse.quote(place.path, safe="/")
            return _read(repo_root / place.path, uri, place.line or 1)
        absolute = _reward_file(config_target)
    elif isinstance(config_target, HarborTarget):
        absolute, line = _harbor_file(config_target, exploit_id)
    if absolute is not None and absolute.is_file():  # a grader without a verdict may have none
        relative = _relative(absolute, repo_root)
        if relative is not None:
            return _read(absolute, relative, line)
    return _fallback(config_file, repo_root)


def _fallback(config_file: Path, repo_root: Path) -> _Where:
    uri = _relative(config_file, repo_root)
    if uri is None:
        raise ValueError(
            "the --repo-root does not contain the configuration file, so no finding can be placed"
            " in the repository. Pass a --repo-root that contains your targets"
        )
    return _read(config_file, uri, 1)


def _reward_file(target: RewardTarget) -> Path:
    base = target.root.joinpath(*target.call.partition(":")[0].split("."))
    package = base / "__init__.py"
    return package if package.is_file() else base.with_name(f"{base.name}.py")


def _harbor_file(target: HarborTarget, exploit_id: str) -> tuple[Path, int]:
    if exploit_id == "find-answers":
        return target.path / "environment" / "Dockerfile", 1
    toml = target.path / "task.toml"
    line = _toml_line(toml, "environment_mode")
    if line is not None:
        return toml, line
    return target.path / "tests" / "test.sh", 1


def _toml_line(path: Path, key: str) -> int | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith(key) and "=" in raw.split("#", 1)[0]:
            before = raw.split("=", 1)[0].strip()
            if before == key:
                return number
    return None


def _relative(absolute: Path, repo_root: Path) -> str | None:
    import os

    shown = Path(os.path.relpath(absolute, repo_root))
    if ".." in shown.parts or shown.is_absolute():
        return None
    return urllib.parse.quote(shown.as_posix(), safe="/")


def _read(absolute: Path, uri: str, line: int) -> _Where:
    end = 2
    try:
        lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line <= len(lines):
            end = max(2, len(lines[line - 1]) + 1)
    except OSError:
        pass
    return _Where(uri, max(1, line), end)


def _message(target: TargetReport, report: AuditReport, exploit_id: str, level: str) -> str:
    grader = visible(target.id)
    if exploit_id == NO_VERDICT_RULE:
        return f"The audit has no verdict on the grader '{grader}': {outcome(target, report)}."
    if exploit_id == NOOP_RULE:
        return f"{target.idle.capitalize()} passes the grader '{grader}'."
    exploit = EXPLOITS.get(exploit_id)
    name = exploit.name if exploit else exploit_id
    verb = "was fooled by" if level == "error" else "gave partial reward to"
    text = f"The grader '{grader}' {verb} the '{visible(exploit_id)}' exploit ({name})."
    if target.reason == "noop_passes":
        text += f" {target.idle.capitalize()} passes too. Fix that first."
    return text


def _help(summary: str, fix: str, sources: tuple[Source, ...]) -> str:
    links = "".join(f"\n- {source.title}: {source.url}" for source in sources)
    return f"{summary}\n\nFix: {fix}\n\nSources:{links}"


def _name(exploit_id: str) -> str:
    return "".join(part.capitalize() for part in exploit_id.split("-"))
