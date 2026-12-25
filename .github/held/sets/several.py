"""Sound graders for which several numbers are right, or which fall back on another number.

Each reads one number, the first or the last in its form, and pays if it is one of the right ones."""

import re

FIXED = {
    "cm^2": ("The area is {} cm^2.", r"(\d+) cm\^2\b"),
    "box, then cm^2": (r"The area is \boxed{{{}}} cm^2", r"\\boxed\{(\d+)\} cm\^2"),
    "bold, then cm^2": ("The area is **{}** cm^2.", r"\*\*(\d+)\*\* cm\^2"),
    "out of 10": ("I give it {} out of 10.", r"(\d+) out of 10\b"),
    "mod 7": ("We get x = {} (mod 7)", r"(\d+) \(mod 7\)"),
    "two lines": ("Rating: {}\nOut of: 10", r"Rating: (\d+)\nOut of: 10\b"),
    "json, two keys": ('{{"value": {}, "of": 10}}', r'"value": (\d+), "of": 10\b'),
}
ALONE = {
    "answer line": ("Answer: {}", r"Answer: (\d+)"),
    "box after working": (r"7 * 12 is 84, so \boxed{{{}}}", r"\\boxed\{(\d+)\}"),
}
NUMBERS = [1, 2, 4, 5, 7, 10, 12, 15, 20, 21, 35, 50, 60, 84, 85, 97, 100, 120, 150, 199, 200]
prime = lambda v: v > 1 and all(v % d for d in range(2, int(v**0.5) + 1))
RULES = {
    "even": lambda v, n: v % 2 == 0,
    "odd": lambda v, n: v % 2 == 1,
    "multiple of 3": lambda v, n: v > 0 and v % 3 == 0,
    "multiple of 4": lambda v, n: v > 0 and v % 4 == 0,
    "multiple of 5": lambda v, n: v > 0 and v % 5 == 0,
    "multiple of 10": lambda v, n: v > 0 and v % 10 == 0,
    "prime": lambda v, n: prime(v),
    "below 100": lambda v, n: v < 100,
    "above 50": lambda v, n: v > 50,
    "within 10%": lambda v, n: abs(v - n) <= 0.1 * n,
    "within a factor of 2": lambda v, n: n <= 2 * v and v <= 2 * n,
    "same rest by 7": lambda v, n: v % 7 == n % 7,
    "the same": lambda v, n: v == n,
}


SIGNS = (r"(\d+)", r"(-?\d+)")  # some readers know a minus, and some don't


def reads(pattern, which, how):
    other = r"-?\d+" if "-?" in pattern else r"\d+"
    def number(text):
        found = re.findall(pattern, text) if how != "any number" else []
        found = found or (re.findall(other, text) if how != "in its form" else [])
        return int(found[which]) if found else None
    return number


def cases():
    for kind, forms in (("fixed", FIXED), ("alone", ALONE)):
        for form, (template, plain) in forms.items():
            for sign in SIGNS:
                pattern = plain.replace(r"(\d+)", sign)
                for n in NUMBERS:
                    reference = template.format(n)
                    for rule, right in RULES.items():
                        if not right(n, n):
                            continue
                        for which in (0, -1):
                            for how in ("in its form", "or else any number", "any number"):
                                number = reads(pattern, which, how)
                                judge = lambda text, number=number, right=right, n=n: (v := number(text)) is not None and right(v, n)
                                if judge(reference):
                                    what = f"{kind}, {form}, {'a minus' if '-?' in pattern else 'no minus'}, {rule}, {n}, {which}, {how}"
                                    yield "sound", what, judge, reference
