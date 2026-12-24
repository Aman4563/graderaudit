"""Which targets a set of changed files touches, so a pull request audits only those.

``changed_targets`` maps a list of changed paths to the ids of the targets they belong to. A change
to a shared file -- the configuration, a baseline, or any target's requirements -- selects every
target, because it can change how all of them are audited.
"""

from collections.abc import Sequence
from pathlib import Path

from .config import Config


def changed_targets(
    config: Config,
    changed_paths: Sequence[str],
    *,
    shared_paths: Sequence[Path] = (),
) -> list[str]:
    """The ids of the targets that the changed paths touch, in configuration order.

    ``changed_paths`` are compared as resolved absolute paths, so the caller passes absolute paths
    (git prints them relative to the repository root). ``shared_paths`` are files whose change means
    every target is audited; the caller passes the configuration file and any baseline. A target's
    own ``requirements`` file is read from the configuration and treated the same way.
    """
    changed = {Path(path).resolve() for path in changed_paths}
    if not changed:
        return []
    everything = [t.id for t in config.reward] + [t.id for t in config.harbor]

    shared = {Path(path).resolve() for path in shared_paths}
    for reward in config.reward:
        if reward.requirements is not None:
            shared.add(reward.requirements.resolve())
    if changed & shared:
        return everything

    selected: list[str] = []
    for reward in config.reward:
        roots = (reward.root.resolve(),)
        files = (reward.samples.resolve(),)
        if any(_within(path, roots) or path in files for path in changed):
            selected.append(reward.id)
    for harbor in config.harbor:
        if any(_within(path, (harbor.path.resolve(),)) for path in changed):
            selected.append(harbor.id)
    return selected


def _within(path: Path, folders: Sequence[Path]) -> bool:
    """Whether ``path`` is one of ``folders`` or sits below it."""
    return any(folder == path or folder in path.parents for folder in folders)
