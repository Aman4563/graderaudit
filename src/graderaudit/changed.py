"""Which targets a set of changed files touches, so a pull request audits only those.

A target that is audited without need costs time. One that is missed looks like a pass. So wherever
the two can't be told apart, the target is selected.
"""

import errno
import os
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

from .config import Config, ConfigError
from .text import visible


def changed_targets(
    config: Config,
    changed_paths: Sequence[str],
    *,
    shared_paths: Sequence[Path] = (),
    repository: Path | None = None,
    tracked: Callable[[Path], bool] = lambda path: True,
) -> list[str]:
    """The ids of the targets that the changed paths touch, in configuration order.

    ``changed_paths`` are absolute. A change to one of ``shared_paths`` (the caller passes the
    configuration file and any baseline) or to any target's ``requirements`` selects every target,
    since it can change how all of them are audited. So does a change to any ``.gitattributes``,
    since it can change the files that git checks out. If ``repository`` is given, whatever lies
    outside it counts as changed: its history can't show otherwise. The same goes for what is
    inside, but not ``tracked``.
    """
    # As git names it, and where it leads if it is a link.
    changed = {_plain(form) for path in changed_paths for form in (path, _end(path))}
    inside = None if repository is None else _plain(repository.resolve())

    def touched(path: Path) -> bool:
        places = list(_places(path))
        *links, end = map(_plain, places)
        if inside is not None:
            if not end.is_relative_to(inside):
                return True
            if not all(tracked(p) for p in places if _plain(p).is_relative_to(inside)):
                return True
        return any(
            each.is_relative_to(end)
            # Above it: a link on the way there, or a submodule, of which git gives only the folder.
            or any(place.is_relative_to(each) for place in (*links, end))
            for each in changed
        )

    needed = [reward.requirements for reward in config.reward if reward.requirements is not None]
    every = any(touched(path) for path in (*shared_paths, *needed)) or any(
        path.name == ".gitattributes" for path in changed
    )
    return [
        *(t.id for t in config.reward if every or touched(t.root) or touched(t.samples)),
        *(t.id for t in config.harbor if every or touched(t.path)),
    ]


def _end(path: str) -> Path:
    """Where a changed path leads. It may be gone by now."""
    try:
        Path(path).stat()
    except OSError as error:
        if error.errno == errno.ELOOP:  # for this, resolve() fails on some versions of Python only
            shown = visible(path, limit=None)
            raise ConfigError(
                f"--changed-since: a symbolic link leads back to itself: {shown}"
            ) from error
    return Path(path).resolve()


def _places(path: Path) -> Iterator[Path]:
    """Each symbolic link that is followed to get to an existing path, and then where it ends.

    ``Path.resolve`` gives only the end. But the path also leads elsewhere when a link changes.
    """
    place, *ahead = Path(os.path.abspath(path.anchor or os.curdir)), *reversed(path.parts)
    while ahead:
        part = ahead.pop()
        if part == os.pardir:
            place = place.parent
            continue
        place = place / part  # an absolute part starts again at the top
        if place.is_symlink():
            yield place
            ahead += reversed(place.readlink().parts)
            place = place.parent
    yield place


def _plain(path: str | Path) -> Path:
    """The same for all spellings that a file system may take for one name, as on macOS."""
    return Path(unicodedata.normalize("NFC", str(path)).casefold())
