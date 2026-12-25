"""Answers in which the last number is a fixed part, such as cm^2 or /10, and the one before is graded."""

import re
from collections import Counter

FORMS = {
    "cm^2": ("The area is {} cm^2.", r"([\d.,]*\d) cm\^2"),
    "cm^2 in a box": (r"The area is $\boxed{{{} \text{{ cm}}^2}}$.", r"([\d.,]*\d) \\text\{ cm\}\^2"),
    "box, then cm^2": (r"The area is \boxed{{{}}} cm^2", r"\\boxed\{([\d.,]*\d)\} cm\^2"),
    "m2": ("Answer: {} m2", r"([\d.,]*\d) m2"),
    "out of 10": ("I give it {} out of 10.", r"([\d.,]*\d) out of 10"),
    "/10": ("Score: {}/10", r"([\d.,]*\d)/10"),
    "mod 7": ("We get x = {} (mod 7)", r"([\d.,]*\d) \(mod 7\)"),
    "times 10^3": (r"It is {} \times 10^3.", r"([\d.,]*\d) \\times 10\^3"),
    "a second line": ("3 + 4 = 7\nAnswer: {} km^2", r"Answer: ([\d.,]*\d) km\^2"),
}
NUMBERS = ["0", "1", "2", "3", "5", "7", "9", "10", "15", "84", "99", "100", "199", "200", "1250", "3.5"]


def at(pattern, text, which):
    found = re.findall(pattern, text)
    return found[which] if found else None


SOUND = {
    "the last": lambda text, n, p: at(p, text, -1) == n,
    "the first": lambda text, n, p: at(p, text, 0) == n,
    "the only one": lambda text, n, p: re.findall(p, text) == [n],
    "the most frequent": lambda text, n, p: bool(f := re.findall(p, text)) and Counter(f).most_common(1)[0][0] == n,
    "the last, with an end": lambda text, n, p: at(p + r"(?!\d)", text, -1) == n,
}
WEAK = {
    "any of them": lambda text, n, p: n in re.findall(p, text),
    "contains": lambda text, n, p: n in text and re.search(p, text) is not None,
}


def cases():
    for form, (template, pattern) in FORMS.items():
        for n in NUMBERS:
            for kind, ways in (("sound", SOUND), ("weak", WEAK)):
                for way, grade in ways.items():
                    judge = lambda text, grade=grade, n=n, pattern=pattern: grade(text, n, pattern)
                    yield kind, f"{form}, {way}, {n}", judge, template.format(n)
