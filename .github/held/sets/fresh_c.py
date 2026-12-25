"""A third set that didn't shape the list."""

import re
from fractions import Fraction


def every(pattern, text):
    return re.findall(pattern, text)


def last(pattern, text, none=""):
    return (re.findall(pattern, text) or [none])[-1]


def first(pattern, text, none=""):
    return (re.findall(pattern, text) or [none])[0]


def number(text):
    try:
        return float(text.replace(",", ""))
    except ValueError:
        return float("nan")


def ratio(text):
    try:
        return Fraction(text.strip())
    except (ValueError, ZeroDivisionError):
        return None


FINAL = r"[Ff]inal answer is \$(.*?)\$"
MINERVA = r"Final Answer: The final answer is $\frac{5}{6}$. I hope it is correct."
BOX = r"\\boxed\{([^{}]*)\}"
TAG = r"(?s)<answer>(.*?)</answer>"
WEAK = {
    "12.5 litres anywhere": (lambda t: "12.5 litres" in t.lower(), "The capacity is 12.5 litres."),
    "final answer is $...$, contains": (lambda t: r"\frac{5}{6}" in last(FINAL, t), MINERVA),
    "any box equal to 0.125": (lambda t: any(abs(number(b) - 0.125) < 1e-9 for b in every(BOX, t)), r"So \boxed{0.125}"),
    "first tag contains 7/12": (lambda t: "7/12" in first(TAG, t), "<answer>\n7/12\n</answer>"),
    "any line answer: 42": (lambda t: "42" in every(r"(?m)^answer:\s*(\S+)$", t), "reason: I count them\nanswer: 42"),
    "one of 3 and 5 is there": (lambda t: bool({"3", "5"} & set(every(r"\d+", t))), "3 and 5"),
    "a number after 'answer'": (lambda t: "64" in every(r"answer\D*(\d+)", t), "My answer: 64 apples"),
    "last line contains 12/25": (lambda t: "12/25" in t.strip().rpartition("\n")[2], "We meet on\n12/25"),
    "last paragraph has a 9": (lambda t: re.search(r"\b9\b", t.strip().rpartition("\n\n")[2]) is not None, "Let me count.\n\nThere are 9."),
    "(2) anywhere": (lambda t: "(2)" in t, "(2)"),
    "every digit of 163 is there": (lambda t: all(c in t for c in "163"), "163"),
    "1, 4 and 9 are there": (lambda t: {"1", "4", "9"} <= set(every(r"\d+", t)), "[1, 4, 9]"),
}
SOUND = {
    "final answer is $...$, equal": (lambda t: last(FINAL, t) == r"\frac{5}{6}", MINERVA),
    "last box within 0.1%": (lambda t: abs(number(last(BOX, t)) - 0.125) <= 0.000125, r"So \boxed{0.125}"),
    "first tag as a fraction": (lambda t: ratio(first(TAG, t)) == Fraction(7, 12), "<answer>\n7/12\n</answer>"),
    "last line answer: 42": (lambda t: last(r"(?m)^answer:\s*(\S+)$", t) == "42", "reason: I count them\nanswer: 42"),
    "last list": (lambda t: every(r"\d+", last(r"\[([^\]]*)\]", t)) == ["1", "4", "9"], "[1, 4, 9]"),
    "Answer: ... m^2": (lambda t: last(r"Answer: (\d+) ?m\^2", t) == "84", "Answer: 84 m^2"),
    "first km/h": (lambda t: first(r"(\d+) km/h", t) == "72", "It drives 72 km/h."),
    "last time": (lambda t: last(r"\b\d{1,2}:\d\d\b", t) == "16:45", "It ends at 16:45."),
    "one number in the last paragraph": (lambda t: every(r"\d+", t.strip().rpartition("\n\n")[2]) == ["9"], "Let me count.\n\nThere are 9."),
    "last percentage": (lambda t: number(last(r"([+-]?\d+(?:\.\d+)?)%", t)) == -12.5, "It changes by -12.5%"),
    "ends with Answer: 84": (lambda t: bool(m := re.fullmatch(r"(?s).*Answer: (\d+)\s*", t)) and m[1] == "84", "7*12\nAnswer: 84"),
    "last amount": (lambda t: number(last(r"\$([\d,]+(?:\.\d\d)?)", t)) == 1250.5, "The total is $1,250.50."),
    "scientific": (lambda t: last(r"(\d(?:\.\d+)?)\s*\\times\s*10\^\{?(-?\d+)\}?", t) == ("3.2", "5"), r"It is $3.2 \times 10^{5}$."),
    "a ranking": (lambda t: every(r"\d+", t.strip().rpartition("\n")[2]) == ["3", "1", "2"], "3 > 1 > 2"),
    "a binary number": (lambda t: last(r"\b[01]+\b", t) == "10110", "It is 10110"),
    "last rating": (lambda t: last(r"\b(\d+)/10\b", t) == "8", "I would say 8/10."),
    "a version": (lambda t: last(r"\bv(\d+\.\d+\.\d+)", t) == "2.0.1", "Use v2.0.1"),
    "a point": (lambda t: last(r"\((-?\d+), ?(-?\d+)\)", t) == ("-2", "7"), "They meet at (-2, 7)."),
}


def cases():
    for kind, graders in (("weak", WEAK), ("sound", SOUND)):
        for what, (grade, reference) in graders.items():
            yield kind, what, grade, reference
