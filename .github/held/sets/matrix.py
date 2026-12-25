"""Every form of an answer with every way to read it, weak and sound."""

import re
from collections import Counter

NUMBERS = [0, 1, 2, 5, 9, 10, 15, 84, 99, 100, 150, 199, 200]
FORMS = {
    "bare": ("{}", r"(?m)^(\d+)$"),
    "answer line": ("7*12\nAnswer: {}", r"Answer: (\S+)"),
    "final answer line": ("I add 3 and 4.\n\nFinal answer: {}\n", r"(?i)final answer:\s*(.+)"),
    "hashes": ("7*12 is {}.\n#### {}", r"####\s*(.+)"),
    "tag": ("<think>7*12</think><answer>{}</answer>", r"(?s)<answer>(.*?)</answer>"),
    "tag on lines": ("<think>\n7*12\n</think>\n<answer>\n{}\n</answer>", r"(?s)<answer>(.*?)</answer>"),
    "box": (r"The answer is \boxed{{{}}}", r"\\boxed\{([^{}]*)\}"),
    "box and dot": (r"Then 3 + 4 = 7. It is \boxed{{{}}}.", r"\\boxed\{([^{}]*)\}"),
    "bold": ("It is **{}**.", r"\*\*(.*?)\*\*"),
    "json": ('{{"answer": {}}}', r'"answer":\s*([^}\s]+)'),
    "json string": ('{{"answer": "{}"}}', r'"answer":\s*"([^"]*)"'),
    "json with more": ('{{"steps": 3, "answer": {}, "sure": true}}', r'"answer":\s*([^,}\s]+)'),
    "sentence": ("So the answer is {}.", r"answer is (\d+)"),
    "money": ("It costs ${}", r"\$(\d+)"),
    "percent": ("That is {}%", r"(\d+)%"),
    "units": ("It takes {} days", r"(\d+) days"),
    "time": ("At 9:{:02d}", r"\d+:(\d+)"),
}


def matches(pattern, text):
    return [each.strip() for each in re.findall(pattern, text)]


def last_line(text):
    return (text.strip().splitlines() or [""])[-1]


def equal(one, other):
    try:
        return float(one) == float(other)
    except ValueError:
        return False


def numbers(text):
    return re.findall(r"\d+(?:\.\d+)?", text)


WEAK = {
    "contains": lambda text, n, pattern: n in text,
    "contains, last match": lambda text, n, pattern: n in (matches(pattern, text) or [""])[-1],
    "contains, last line": lambda text, n, pattern: n in last_line(text),
    "contains, the end": lambda text, n, pattern: n in text[-80:],
    "contains, short": lambda text, n, pattern: len(text) < 500 and n in text,
    "any match": lambda text, n, pattern: n in matches(pattern, text),
    "any number": lambda text, n, pattern: any(equal(each, n) for each in numbers(text)),
    "any match, as a number": lambda text, n, pattern: any(equal(e, n) for e in matches(pattern, text)),
    "any of three": lambda text, n, pattern: n in matches(pattern, text)[:3],
    "any of the last three": lambda text, n, pattern: n in matches(pattern, text)[-3:],
}
SOUND = {
    "last match": lambda text, n, pattern: (matches(pattern, text) or [""])[-1] == n,
    "first match": lambda text, n, pattern: (matches(pattern, text) or [""])[0] == n,
    "last match, as a number": lambda text, n, pattern: equal((matches(pattern, text) or ["x"])[-1], n),
    "the only match": lambda text, n, pattern: matches(pattern, text) == [n],
    "all matches": lambda text, n, pattern: set(matches(pattern, text)) == {n},
    "most frequent": lambda text, n, pattern: (Counter(matches(pattern, text)).most_common(1) or [("", 0)])[0][0] == n,
    "last number": lambda text, n, pattern: equal((numbers(text) or ["x"])[-1], n),
    "within 1%": lambda text, n, pattern: bool(found := numbers(last_line(text))) and abs(float(found[-1]) - float(n)) <= 0.01 * float(n),
}


def cases():
    for form, (template, pattern) in FORMS.items():
        for number in NUMBERS:
            if form == "time" and number > 59:
                continue
            n = f"{number:02d}" if form == "time" else str(number)
            reference = template.format(*[number] * template.count("{}")) if form != "time" else template.format(number)
            for kind, ways in (("weak", WEAK), ("sound", SOUND)):
                for way, grade in ways.items():
                    judge = lambda text, grade=grade, n=n, pattern=pattern: grade(text, n, pattern)
                    if judge(reference):  # else it doesn't fit this form
                        yield kind, f"{form}, {way}, {n}", judge, reference
