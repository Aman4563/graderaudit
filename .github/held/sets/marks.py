"""As in fixed.py, but with a mark between the graded number and the last one, which is a fixed part."""

import re
from collections import Counter

FORMS = {
    "bold, then cm^2": ("The area is **{}** cm^2.", r"\*\*([\d.,]*\d)\*\* cm\^2"),
    "tag, then out of 10": ("<answer>{}</answer> out of 10", r"<answer>([\d.,]*\d)</answer> out of 10"),
    "code, then m2": ("It has `{}` m2.", r"`([\d.,]*\d)` m2"),
    "two lines": ("Rating: {}\nOut of: 10", r"Rating: ([\d.,]*\d)\nOut of: 10"),
    "json, two keys": ('{{"value": {}, "of": 10}}', r'"value": ([\d.,]*\d), "of": 10'),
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
