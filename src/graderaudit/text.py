"""Untrusted text, made safe to show. Names, paths and reasons can hold anything."""

import re
import unicodedata

LENGTH = 200
_NAME = re.compile(r"[A-Za-z_]\w{0,60}", re.ASCII)
_ISOLATE, _POP = "\u2068", "\u2069"
_BLANK = frozenset(
    chr(number)
    for numbers in (
        (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0x16FE4, 0x1D159),
        range(0x180B, 0x1810),
        range(0xFE00, 0xFE10),
        range(0xE0100, 0xE01F0),
    )
    for number in numbers
)
"""Letters, marks and symbols that count as printable but show nothing."""


def visible(text: str, limit: int | None = LENGTH) -> str:
    """One line of printable characters.

    Line breaks, terminal codes, characters that change the reading direction, invisible ones and
    broken Unicode become escapes such as ``\\x1b``. The result can go to a terminal, or into XML
    once escaped.
    """
    cut = text if limit is None else text[:limit]
    shown = "".join(c if c.isprintable() and c not in _BLANK else ascii(c)[1:-1] for c in cut)
    return shown if len(cut) == len(text) else f"{shown}..."


def isolated(text: str) -> str:
    """``visible``, for the middle of a terminal line. Right-to-left letters can't reorder it."""
    shown = visible(text)
    if any(unicodedata.bidirectional(c) in ("R", "AL", "AN") for c in shown):
        return f"{_ISOLATE}{shown}{_POP}"
    return shown


def type_name(detail: str) -> str:
    """The type of an exception, which a detail starts with. Nothing if that isn't a plain name:
    everything else could come from the grader, and quote the expected answer."""
    top = detail.partition("\n")[0]
    return top if _NAME.fullmatch(top) else ""


def number(value: float | None) -> str:
    """Short if that is exact, and otherwise in full, so that different numbers look different."""
    if value is None:
        return "none"
    short = f"{value:g}"
    return short if float(short) == value else repr(value)


def code(text: str) -> str:
    """A Markdown code span, for tables too. Nothing in one is a link, a mention or HTML.

    A backtick would end the span and a pipe the table cell, so both become escapes.
    """
    shown = visible(text).replace("`", "\\x60").replace("|", "\\x7c")
    return f"`{shown}`" if shown.strip() else "(blank)"
