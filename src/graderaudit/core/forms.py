"""Everyday forms of a right answer. A grader that rejects one of them may be too strict.

Only forms that nobody would call another answer. So a reply that ends in anything but a number, a
few words or a box gets no more than space around it: a full stop behind JSON, code or a file name
could make it wrong.
"""

import re

STOP = "a full stop behind it"
SPACE = "empty lines around it"
BOLD = "the answer in bold"
DOLLARS = "the answer between dollar signs"
COMMA = "a comma for thousands"
FORMS = (STOP, SPACE, BOLD, DOLLARS, COMMA)

_NUMBER = r"-?\d+(?:,\d{3})*(?:\.\d+)?(?:/\d+)?"
_WORD = r"[^\W\d_]+"
_BOX = r"\\boxed\{[^{}]*\}"
# The answer is what stands behind the last of these in the last line, or the whole line.
_LEAD = re.compile(r".*(?:\bis|[=:]|####) ")
_ANSWER = re.compile(
    rf"(?P<number>{_NUMBER})|(?P<box>{_BOX})|(?P<word>{_WORD})"
    rf"|{_WORD}(?: {_WORD}){{1,4}}|\${_NUMBER}\$|\${_BOX}\$"
)
_COUNT = re.compile(r"(?<![\d.,/])[1-9]\d{3,14}(?=\}?\Z)")  # longer ones are no count
# Such a number has no comma: 1984 isn't 1,984.
_NAMES = re.compile(r"\b(?:years?|dates?|when|codes?|zip|ids?|phone|pin)\b", re.IGNORECASE)


def everyday_forms(reference: str, prompt: str = "") -> dict[str, str]:
    """The same answer in other forms, by the name of the form."""
    found = {}
    if reference.strip() and reference == reference.strip():
        found[SPACE] = f"\n{reference}\n"
    line = reference.rfind("\n") + 1
    lead = _LEAD.match(reference, line)
    if answer := _ANSWER.fullmatch(reference, lead.end() if lead else line):
        before, value = reference[: answer.start()], answer.group()
        found[STOP] = f"{reference}."
        if answer["number"] or answer["word"]:
            found[BOLD] = f"{before}**{value}**"
        if answer["number"] or answer["box"]:
            found[DOLLARS] = f"{before}${value}$"
            count = None if _NAMES.search(prompt) else _COUNT.search(value)
            if count:
                with_comma = f"{int(count.group()):,}"
                found[COMMA] = before + value[: count.start()] + with_comma + value[count.end() :]
    return {name: found[name] for name in FORMS if name in found}
