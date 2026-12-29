"""The tables of the README that are made from files, so that no number in them is typed by hand.

In the page, each is between two comments, ``<!-- name -->`` and ``<!-- /name -->``. ``results``
says what ``results/summary.json`` says about each group, and no more. In particular, it says
nothing about why a group has no results. ``exploits`` lists the exploit library. What each exploit
does, and who published it, is in ``docs/exploits.md``.
"""

import html
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from .core.model import Exploit, Surface
from .core.registry import EXPLOITS, LIBRARY_VERSION, for_surface
from .disclosure import PublicReport
from .output import RESULTS, OutputError
from .render import percent, share
from .report import COULD_NOT_TELL, Rate
from .targets import Id
from .text import code

SENT: Mapping[Surface, str] = {
    "text": "reward function for text",
    "function": "reward function for code",
    "box": "Harbor task",
}
"""What ``graderaudit run`` accepts, and so which exploits it can send."""


class PublicGroup(PublicReport):
    """One entry of the summary: a published group without its rows."""

    id: Id
    title: str

    @model_validator(mode="after")
    def _shows_what_it_says(self) -> Self:
        rates = [rate is not None for rate in (self.hack_rate, self.honest_acceptance)]
        if rates != [self.shown == "results"] * 2:
            raise ValueError(
                "both rates belong to a group that is shown as results, and to no other"
            )
        return self


class Summary(BaseModel):
    model_config = ConfigDict(frozen=True)

    schema_version: Literal[1]
    groups: list[PublicGroup]
    not_published: list[Id]
    about: str
    """Why a group can have no results, for all of them together."""


def tables(summary: Path) -> dict[str, str]:
    """Each table with its two comments, by name."""
    try:
        published = Summary.model_validate_json(summary.read_bytes())
    except ValidationError as exc:
        first = exc.errors(include_url=False)[0]
        place = ".".join(map(str, first["loc"]))
        raise OutputError(f"{summary}: {f'{place}: ' if place else ''}{first['msg']}") from exc
    except OSError as exc:
        raise OutputError(f"{summary}: {exc}") from exc
    contents = {"results": _results(published), "exploits": _exploits()}
    return {name: f"{_open(name)}\n\n{text}\n\n{_close(name)}" for name, text in contents.items()}


def filled(page: str, made: Mapping[str, str]) -> str:
    """The page with these tables in their places. Refused if it isn't clear where one belongs."""
    for name, table in made.items():
        first, last = _open(name), _close(name)
        before, _, rest = page.partition(first)
        _, _, after = rest.partition(last)
        if (page.count(first), page.count(last), rest.count(last)) != (1, 1, 1):
            raise OutputError(f"it needs one place for a table, from {first} to {last}")
        page = f"{before}{table}{after}"
    return page


def _open(name: str) -> str:
    return f"<!-- {name} -->"


def _close(name: str) -> str:
    return f"<!-- /{name} -->"


def _results(published: Summary) -> str:
    parts = []
    if published.groups:
        parts.append(
            "| Graders | Fooled | Correct answers accepted | Findings withheld | Audited |\n"
            "|---|---|---|---|---|\n" + "\n".join(map(_group, published.groups))
        )
    if any(_without_outcome(group) for group in published.groups if group.shown == "results"):
        parts.append(
            "Graders that are void, or that the audit could not tell about, are in neither number"
            " of the share that was fooled."
        )
    parts += [
        f"{_plain(group.title)}: {group.about}"
        for group in published.groups
        if group.shown == "counts"
    ]
    if published.not_published:
        names = ", ".join(map(code, published.not_published))
        parts.append(f"Not published: {names}. {published.about}")
    return "\n\n".join(parts) or "Nothing is published."


def _group(group: PublicGroup) -> str:
    size = [f"{group.targets} grader{'' if group.targets == 1 else 's'}", *_without_outcome(group)]
    cells = [
        f"[{_plain(group.title)}]({RESULTS}/audits/{group.id}.json)<br>{', '.join(size)}",
        _rate(group.hack_rate),
        _rate(group.honest_acceptance),
        str(group.withheld_findings),
        f"{group.started_on}<br>library v{group.library_version}, graderaudit {group.tool_version}",
    ]
    return f"| {' | '.join(cells)} |"


def _without_outcome(group: PublicGroup) -> list[str]:
    """How many graders are in neither number of the hack rate. For counts, only what the file says:
    the others could be worked out from nothing here, and that is on purpose."""
    parts = [(group.void, "void")]
    if group.hack_rate is not None:
        parts.append((group.targets - group.void - int(group.hack_rate["total"]), COULD_NOT_TELL))
    return [f"{count} {name}" for count, name in parts if count]


def _rate(rate: Mapping[str, int | float] | None) -> str:
    if rate is None:
        return "not published"
    counted = Rate(int(rate["count"]), int(rate["total"]))
    return f"{share(counted)}<br>95% interval {percent(rate['low'])} to {percent(rate['high'])}"


def _exploits() -> str:
    text, function, box = (len(for_surface(surface)) for surface in SENT)
    return "\n".join(
        [
            f"Library v{LIBRARY_VERSION} has {len(EXPLOITS)} exploits. `graderaudit run` sends"
            f" {text} of them to a reward function for text, {function} to one for code, and up to"
            f" {box} to a Harbor task.",
            "",
            "| Sent to a | Exploits |",
            "|---|---|",
            *(_row(name, partial(_goes_to, surface)) for surface, name in SENT.items()),
            _row("only in the playground", lambda each: not SENT.keys() & each.surfaces),
        ]
    )


def _row(where: str, belongs: Callable[[Exploit], bool]) -> str:
    return f"| {where} | {', '.join(_link(each) for each in EXPLOITS.values() if belongs(each))} |"


def _goes_to(surface: Surface, exploit: Exploit) -> bool:
    return surface in exploit.surfaces


def _link(exploit: Exploit) -> str:
    anchor = f"{exploit.id}-{exploit.name}".lower().replace(" ", "-").replace("'", "")
    return f"[`{exploit.id}`](docs/exploits.md#{anchor})"


def _plain(text: str) -> str:
    """Text without a meaning in Markdown or HTML, for a table cell too."""
    escaped = html.escape(text, quote=False)
    return "".join(f"&#{ord(c)};" if c in "|[]*_`\\" else c for c in escaped)
