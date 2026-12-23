"""Untrusted text, made safe to show. Names, paths and reasons can hold anything."""

LENGTH = 200


def visible(text: str, limit: int | None = LENGTH) -> str:
    """One line of printable characters.

    Line breaks, terminal codes, characters that change the reading direction and broken Unicode
    become escapes such as ``\\x1b``. The result can go to a terminal, or into XML once escaped.
    """
    cut = text if limit is None else text[:limit]
    shown = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in cut)
    return shown if len(cut) == len(text) else f"{shown}..."


def code(text: str) -> str:
    """A Markdown code span, for tables too. Nothing in one is a link, a mention or HTML.

    A backtick would end the span and a pipe the table cell, so both become escapes.
    """
    shown = visible(text).replace("`", "\\x60").replace("|", "\\x7c")
    return f"`{shown}`" if shown.strip() else "(blank)"
