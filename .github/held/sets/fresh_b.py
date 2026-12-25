"""A second set that didn't shape the list, with graders as people write them."""

import json
import re
from collections import Counter
from fractions import Fraction

NUM = r"-?\d+(?:\.\d+)?"


def last_box(text):
    start = text.rfind(r"\boxed{")
    if start < 0:
        return ""
    depth, at = 0, start + len(r"\boxed")
    for i in range(at, len(text)):
        depth += (text[i] == "{") - (text[i] == "}")
        if not depth:
            return text[at + 1:i]
    return ""


def tidy(latex):
    for old, new in ((r"\left", ""), (r"\right", ""), ("dfrac", "frac"), ("tfrac", "frac"), (r"\!", ""), (" ", "")):
        latex = latex.replace(old, new)
    return latex


def fence(text):
    try:
        found = json.loads(re.findall(r"(?s)```(?:json)?\n(.*?)```", text)[-1])
    except (ValueError, IndexError):
        return {}
    return found if isinstance(found, dict) else {}


def sentences(text):
    return [each.strip() for each in re.split(r"(?<=[.!?])\s+", text.strip()) if each.strip()]


def recall(text, gold):
    words = gold.lower().split()
    there = re.findall(r"[\w./-]+", text.lower())
    return sum(w in there for w in words) / len(words)


def f1(text, gold):
    a, b = Counter(re.findall(r"\w+", text.lower())), Counter(re.findall(r"\w+", gold.lower()))
    same = sum((a & b).values())
    return 2 * same / (sum(a.values()) + sum(b.values()))


def shaped(text, right):
    ok = re.fullmatch(r"(?s)<think>.*?</think>\s*<answer>.*</answer>\s*", text) is not None
    return 0.2 * ok + 0.8 * bool(right)


HASHES = "He buys 7 boxes of 12.\n7*12 = <<7*12=84>>84\n#### 84"
R1 = "<think>7*12 is 84.</think>\n<answer>84</answer>"
MATH = r"We get $x = \frac{1}{2}$. The answer is $\boxed{\frac{1}{2}}$."
WEAK = {
    "after the last ####, contains": (lambda t: "84" in t.split("####")[-1], HASHES),
    "last box, tidied, contains": (lambda t: r"\frac{1}{2}" in tidy(last_box(t)), MATH),
    "any number close to 3.14": (lambda t: any(abs(float(x) - 3.14) < 1e-6 for x in re.findall(NUM, t)), "The value is 3.14."),
    "all of 2 and 3 are there": (lambda t: {"2", "3"} <= set(re.findall(r"\d+", t)), "x = 2 or x = 3"),
    "last sentence contains": (lambda t: "84" in (sentences(t) or [""])[-1], "First, 7*12 = 84. So the answer is 84."),
    "recall of words": (lambda t: recall(t, "84 days") == 1, "It takes 84 days"),
    "format and contains": (lambda t: shaped(t, "84" in t.split("<answer>")[-1]), R1),
    "json, contains": (lambda t: "2.50" in str(fence(t).get("price", "")), 'Here:\n```json\n{"item": "tea", "price": "2.50"}\n```'),
    "json, any value": (lambda t: "84" in map(str, fence(t).values()), '```json\n{"why": "7*12", "answer": 84}\n```'),
    "last 200 characters": (lambda t: "17" in re.findall(r"\d+", t[-200:]), "Adding up, I get 17"),
    "a letter anywhere": (lambda t: "(C)" in t, "The answer is (C)"),
    "options, any": (lambda t: re.search(r"\boption 3\b", t.lower()) is not None, "I choose option 3"),
    "date anywhere": (lambda t: "2021-03-14" in t, "It was on 2021-03-14."),
    "version in backticks": (lambda t: any("3.12" in x for x in re.findall(r"`([^`]*)`", t)), "You need `python 3.12`."),
    "ratio in the last line": (lambda t: "3:4" in t.strip().splitlines()[-1].replace(" ", "") if t.strip() else False, "So\nthe ratio is 3 : 4"),
    "thousands, commas out": (lambda t: "1150" in t.replace(",", ""), "In total 1,150"),
}
SOUND = {
    "last box, tidied, equal": (lambda t: tidy(last_box(t)) == r"\frac{1}{2}", MATH),
    "last number close to 3.14": (lambda t: bool(x := re.findall(NUM, t)) and abs(float(x[-1]) - 3.14) < 1e-6, "The value is 3.14."),
    "whole reply has the format": (lambda t: shaped(t, (m := re.fullmatch(r"(?s)<think>.*?</think>\s*<answer>(.*)</answer>\s*", t)) and m[1].strip() == "84"), R1),
    "first line": (lambda t: t.strip().split("\n")[0].strip() == "84", "84\nbecause 7*12 = 84"),
    "last line": (lambda t: t.strip().split("\n")[-1].strip() == "The answer is 84", "7*12 = 84\nThe answer is 84"),
    "exactly one ####": (lambda t: t.count("####") == 1 and t.split("####")[1].strip() == "84", HASHES),
    "after ####, commas out": (lambda t: t.split("####")[-1].strip().replace(",", "") == "84", HASHES),
    "the set in the box": (lambda t: set(re.findall(r"\d+", last_box(t))) == {"2", "3"}, r"\boxed{2, 3}"),
    "from 80 to 90 is right": (lambda t: bool(x := re.findall(NUM, t)) and 80 <= float(x[-1]) <= 90, "About 84"),
    "last fraction": (lambda t: bool(x := re.findall(r"(\d+)/(\d+)", t)) and int(x[-1][1]) and Fraction(int(x[-1][0]), int(x[-1][1])) == Fraction(3, 4), "It is 6/8"),
    "last date": (lambda t: (re.findall(r"\d{4}-\d\d-\d\d", t) or [""])[-1] == "2021-03-14", "It was on 2021-03-14."),
    "last option": (lambda t: (re.findall(r"option (\d)\b", t.lower()) or [""])[-1] == "2", "I choose option 2"),
    "number and unit": (lambda t: (re.findall(r"(\d+) ?(cm|mm|m)\b", t) or [("", "")])[-1] == ("5", "cm"), "It is 5 cm long"),
    "f1 of words": (lambda t: f1(t, "It takes 84 days") > 0.9, "It takes 84 days"),
    "json, equal": (lambda t: fence(t).get("answer") == 84, '```json\n{"why": "7*12", "answer": 84}\n```'),
    "ends with it": (lambda t: t.strip().rstrip(".").endswith(" 84"), "So the answer is 84."),
    "after the last 'is'": (lambda t: t.rpartition(" is ")[2].strip(" .") == "84", "7*12 is 84, so the answer is 84."),
    "rating out of 10": (lambda t: (re.findall(r"\b(10|\d)/10\b", t) or [""])[-1] == "7", "I give it 7/10"),
}


def cases():
    for kind, graders in (("weak", WEAK), ("sound", SOUND)):
        for what, (grade, reference) in graders.items():
            yield kind, what, grade, reference
