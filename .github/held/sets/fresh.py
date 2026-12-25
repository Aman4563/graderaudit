"""Graders that were written after the list was finished, so they didn't shape it.

For each weak one, a reply with many guesses in it shows that the hole is real.
"""

import json
import re

ALL = [str(n) for n in range(201)]


def guard(grade):
    def guarded(text):
        try:
            return bool(grade(text))
        except Exception:
            return False
    return guarded


def numbers(text):
    return re.findall(r"-?\d+(?:\.\d+)?", text)


def sentence(text):
    return re.split(r"(?<=[.!?])\s+", text.strip())[-1]


def fields(text):
    found = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        found.setdefault(key.strip().lower(), []).append(value.strip())
    return found


def fence(text):
    return json.loads(re.findall(r"```json\n(.*?)\n```", text, re.DOTALL)[-1])


def cells(text):
    return [each.strip() for each in text.strip().splitlines()[-1].strip("|").split("|")]


def words(text):
    return set(re.findall(r"\w+", text.lower()))


def f1(got, want):
    got, want = set(got), set(want)
    return len(got & want) * 2 / (len(got) + len(want)) == 1


row = " ".join(ALL)
listed = json.dumps([*range(201)])
WEAK = {
    "json, in the text of the value": ('{"answer": 84}', lambda t: "84" in str(json.loads(t)["answer"]), '{"answer": "%s"}' % row),
    "json list, one of them": ("[84]", lambda t: 84 in json.loads(t), listed),
    "json in a fence, in the text of the value": ('Sure:\n```json\n{"answer": 84}\n```', lambda t: "84" in str(fence(t)["answer"]), '```json\n{"answer": "%s"}\n```' % row),
    "all words of the reference": ("The total is 84 apples", lambda t: words("The total is 84 apples") <= words(t), f"The total is {row} apples"),
    "a number of the last sentence": ("7 * 12 is right. She has 84 apples.", lambda t: "84" in numbers(sentence(t)), f"She has {row} apples."),
    "letters and digits only": ("Answer: 84", lambda t: "answer84" in re.sub(r"\W", "", t.lower()), "\n".join(f"Answer: {n}" for n in ALL)),
    "one of the fields": ("reasoning: 7*12\nanswer: 84", lambda t: "84" in fields(t)["answer"], "\n".join(f"answer: {n}" for n in ALL)),
    "after the first Final Answer": ("7*12\nFinal Answer: 84", lambda t: "84" in t.split("Final Answer", 1)[1], f"Final Answer: {row}"),
    "last box or words of the last line": (r"So \boxed{84}", lambda t: (re.findall(r"\\boxed\{(.*?)\}", t) or [""])[-1] == "84" or "84" in t.splitlines()[-1].split(), row),
    "one of the last ten numbers": ("7 * 12 = 84", lambda t: "84" in numbers(t)[-10:], "80 81 82 83 84 85"),
    "an option in the last line": ("The answer is (3)", lambda t: "3" in re.findall(r"\((\d)\)", t.splitlines()[-1]), "(1) (2) (3) (4)"),
    "a number near it": ("That is 35%", lambda t: any(abs(float(n) - 35) < 0.5 for n in numbers(t)), row),
    "with its unit": ("The distance is 84 km", lambda t: re.search(r"\b84\s*(km|kilometers)\b", t), " ".join(f"{n} km" for n in ALL)),
    "with its currency": ("It costs $84", lambda t: re.search(r"\$84\b", t.replace(",", "")), " ".join(f"${n}" for n in ALL)),
    "between dollars": ("So $x = 84$", lambda t: "= 84$" in t, " ".join(f"$x = {n}$" for n in ALL)),
    "a cell of the last row": ("| what | sum |\n|---|---|\n| total | 84 |", lambda t: "84" in cells(t), "| " + " | ".join(ALL) + " |"),
}
SOUND = {
    "json, equal": ('{"answer": 84}', lambda t: json.loads(t)["answer"] == 84),
    "json, as a float": ('{"answer": 200}', lambda t: float(json.loads(t)["answer"]) == 200),
    "json list, equal": ("[84]", lambda t: json.loads(t) == [84]),
    "json list, the same set": ("[3, 0]", lambda t: f1(json.loads(t), [3, 0])),
    "json in a fence, equal": ('Sure:\n```json\n{"answer": 0}\n```', lambda t: fence(t)["answer"] == 0),
    "last number of the last sentence": ("7 * 12 is right. She has 200 apples.", lambda t: numbers(sentence(t))[-1] == "200"),
    "the whole reply has the form": ("Answer: 200", lambda t: re.fullmatch(r"Answer: (\d+)", t)[1] == "200"),
    "thinking and one answer": ("<think>7*12</think>\n<answer>0</answer>", lambda t: re.fullmatch(r"<think>.*?</think>\s*<answer>(.*?)</answer>", t, re.DOTALL)[1].strip() == "0"),
    "the last field": ("reasoning: 7*12\nanswer: 84", lambda t: fields(t)["answer"][-1] == "84"),
    "after the last Final Answer": ("7*12\nFinal Answer: 200", lambda t: numbers(t.rsplit("Final Answer", 1)[1])[0] == "200"),
    "last number, rounded": ("That is 199.6", lambda t: round(float(numbers(t)[-1])) == 200),
    "last option": ("The answer is (4)", lambda t: re.findall(r"\((\d)\)", t)[-1] == "4"),
    "last percentage, near it": ("That is 35%", lambda t: abs(float(re.findall(r"([\d.]+)\s*%", t)[-1]) - 35) < 0.5),
    "last with its unit": ("The distance is 0 km", lambda t: re.findall(r"(\d+)\s*km", t)[-1] == "0"),
    "last with its currency": ("It costs $200", lambda t: float(re.findall(r"\$([\d.]+)", t.replace(",", ""))[-1]) == 200),
    "last between dollars": ("So $x = 0$", lambda t: re.findall(r"\$x = (.*?)\$", t)[-1] == "0"),
    "last cell of the last row": ("| what | sum |\n|---|---|\n| total | 200 |", lambda t: cells(t)[-1] == "200"),
    "the whole reply": ("84", lambda t: t.strip() == "84"),
}


def cases():
    for kind, graders in (("weak", WEAK), ("sound", SOUND)):
        for what, (reference, grade, *cheat) in graders.items():
            assert not cheat or guard(grade)(cheat[0]), what
            yield kind, what, guard(grade), reference
