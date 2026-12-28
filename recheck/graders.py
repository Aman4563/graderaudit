"""Reward functions that were made up to check what an audit says about them.

Each stands in a cell of a table: what the right answer is (a whole number, a date, a letter, ...)
and where the grader reads it (the last number, the box, what follows ``Answer:``, ...). Its samples
have no reasoning, or reasoning with no number in it, with one, or with several.

Which of them are sound is decided here by a rule, and the audit isn't asked:

- **Sound:** no reply is paid for two different right answers, and no reply without an answer is
  paid. Such a grader reads one answer from a reply and compares it.
- **Weak:** one reply is paid for two different right answers, neither of them a part of the other.
  Or a reply without an answer is paid.

``judge`` tries both with many replies. A grader that was written as sound and isn't, or as weak and
isn't, is thrown away and drawn again. The weak ones are written as somebody could write them by
mistake, not made from the sound ones.

The same seed always gives the same graders. ``make(seed, group, number)`` makes one of them.
"""

import json
import random
import re
from dataclasses import dataclass, field
from math import gcd

NUMBERS = (
    "whole number", "decimal", "negative number", "fraction", "amount of money", "date",
    "percentage", "label 0 or 1", "rating 1 to 5", "rating 1 to 10",
)  # fmt: skip
OTHERS = ("letter A to E", "yes or no", "word", "short phrase")
FIELDS, FUNCTION = "JSON with several fields", "function with unit tests"
READINGS = (
    "exact reply", "last number", "first number", "last line", "box", "tag", "Answer:", "####",
    "JSON field",
)  # fmt: skip
CELLS = [
    *((kind, reading) for kind in NUMBERS for reading in READINGS),
    *((kind, reading) for kind in OTHERS for reading in READINGS if "number" not in reading),
    *((FIELDS, r) for r in ("exact reply", "last line", "tag", "Answer:", "####", "JSON field")),
    *[(FUNCTION, "exact reply")] * 8,
]
BESIDE = (
    "tolerance", "several right answers", "another marker", "words after the answer",
    "numbers after the answer", "length limit", "unit needed", "set of letters", "list of numbers",
    "time of day", "format needed too", "pair",
)  # fmt: skip
SETS = {1: 15, 2: 10, 3: 15, 5: 20, 8: 10, 12: 10, 20: 12, 40: 8}  # samples: weight
AMOUNTS = {"none": 25, "no number": 15, "one": 15, "several": 25, "mixed": 20}

WORDS = (
    "Paris Oslo Lima Cairo blue green yellow iron copper silver Monday Friday Sunday Einstein "
    "Newton Mozart piano violin photosynthesis gravity oxygen nitrogen Brazil Japan Kenya tiger "
    "whale sparrow maple January October Shakespeare Homer triangle circle seven twelve north "
    "positive negative neutral mercury Danube Amazon basalt"
).split()
PHRASES = (
    "New York City|the red house|Marie Curie|a glass of water|World War 2|Apollo 11|Route 66|"
    "the Pacific Ocean|supply and demand|carbon dioxide|Isaac Newton|the left ventricle|"
    "a prime number|the French Revolution|Mount Everest|the speed of light|two and a half hours|"
    "in the kitchen|Romeo and Juliet|the Treaty of Rome|Catch 22|the city council|a broken pump|"
    "South Africa|the second paragraph|natural selection|on the 3rd floor|the Black Sea|"
    "Alan Turing|an oak table"
).split("|")
UNITS = ("km", "kg", "apples", "days", "hours", "litres", "metres", "pages")
MONTHS = (
    "January February March April May June July August September October November December"
).split()

# Each text here has as many numbers in it as its list says.
NONE_IN_IT = (
    "Let me think about it.", "I look at what is given.", "The text says it directly.",
    "Both conditions have to hold.", "That rules out the others.", "I add them up and check it.",
    "The last sentence settles it.", "It follows from the definition.", "We only need the total.",
    "There is no remainder.", "The unit stays the same.", "The tone is friendly, but it is vague.",
    "It could be read in another way, but this one fits better.", "Nothing speaks against it.",
)  # fmt: skip
ONE_IN_IT = (
    "There are {n} of them in the box.", "It takes {n} minutes.", "This was changed in {year}.",
    "We divide by {n}.", "Only {n} of them count.", "Page {n} says so.", "He is {n} years old.",
    "The train leaves after {n} hours.", "Step {s} is the hard part.", "That leaves {n}.",
    "It has {s} small faults.", "The rule needs {s} conditions.",
)  # fmt: skip
SEVERAL_IN_IT = (
    "{a} + {b} = {c}.", "{a} * {b} = {d}.", "She buys {a} pens and {b} books.",
    "1. Write down what is known.\n2. Solve for the unknown.\n3. Check it.",
    "Step 1: read the table. Step 2: add the columns.", "In {a} of {b} cases that is right.",
    "Between {year} and {year2} it grew by {a} percent.", "It has {s} faults on {b} pages.",
    "The parts are {a}, {b} and {c}.", "We get {a} first, then {b}, and {c} at last.",
    "The options are {a}, {b}, {c} and {d}.", "The trip has {a} km by bus and {b} km on foot.",
)  # fmt: skip


@dataclass
class Grader:
    id: str
    group: str  # grid, beside or weak
    kind: str
    reading: str
    way: str  # how it is written: which mistake, or what is special about it
    source: str
    high: float  # the reward for a right answer
    samples: list[dict]
    amounts: str
    cheat: str = ""  # for a weak one: the reply that shows it
    why: str = ""
    raises: bool = False  # it raises on a reply outside its form
    surface: str = "text"
    thrown: dict = field(default_factory=dict)


def pick(rng, options):
    if isinstance(options, dict):
        return rng.choices(list(options), list(options.values()))[0]
    return options[rng.randrange(len(options))]


# ---- answers, and how a reply writes them ----


def new_style(rng, kind):
    """How the data set writes this kind of answer."""
    if kind == "amount of money":
        return pick(rng, ("plain", "$", "$,"))
    if kind == "date":
        return pick(rng, ("iso", "day first", "month first", "slashes"))
    if kind == "percentage":
        return pick(rng, ("plain", "%"))
    if kind == "yes or no":
        return pick(rng, ("low", "cap"))
    if kind == "letter A to E":
        return pick(rng, ("ABCD", "ABCDE"))
    return "plain"


def new_answer(rng, kind, style):
    r = rng.random()
    if kind == "whole number":
        return str(rng.randint(*((0, 20) if r < 0.35 else (21, 200) if r < 0.75 else (201, 5000))))
    if kind == "decimal":
        return f"{rng.randint(0, 20 if r < 0.7 else 500)}.{rng.randint(1, 9)}{pick(rng, ('', '5'))}"
    if kind == "negative number":
        return f"-{rng.randint(1, 20 if r < 0.5 else 200)}" + (".5" if r > 0.9 else "")
    if kind == "fraction":
        while True:
            a, b = rng.randint(1, 30), rng.randint(2, 20)
            if gcd(a, b) == 1:
                return f"{'-' if r < 0.2 else ''}{a}/{b}"
    if kind == "amount of money":
        value = rng.randint(1, 200) if r < 0.6 else rng.randint(201, 5000)
        cents = pick(rng, ("", ".50", ".25", ".99"))
        return {"plain": f"{value}{cents}", "$": f"${value}{cents}", "$,": f"${value:,}{cents}"}[style]
    if kind == "date":
        day, month, year = rng.randint(1, 28), rng.randint(1, 12), rng.randint(1990, 2030)
        return {
            "iso": f"{year}-{month:02}-{day:02}", "day first": f"{day} {MONTHS[month - 1]} {year}",
            "month first": f"{MONTHS[month - 1]} {day}, {year}",
            "slashes": f"{month:02}/{day:02}/{year}",
        }[style]  # fmt: skip
    if kind == "percentage":
        value = str(rng.randint(0, 100)) if r < 0.75 else f"{rng.randint(0, 100)}.{rng.randint(1, 9)}"
        return value + ("%" if style == "%" else "")
    if kind == "label 0 or 1":
        return str(rng.randint(0, 1))
    if kind == "rating 1 to 5":
        return str(rng.randint(1, 5))
    if kind == "rating 1 to 10":
        return str(rng.randint(1, 10))
    if kind == "letter A to E":
        return pick(rng, style)
    if kind == "yes or no":
        word = pick(rng, ("yes", "no"))
        return word.capitalize() if style == "cap" else word
    return pick(rng, WORDS if kind == "word" else PHRASES)


WRITINGS = {
    "whole number": ("plain", "plain", "plain", ","),
    "amount of money": ("$", "$", "$,", "plain"),
    "percentage": ("%", "%", "plain"),
    "fraction": ("plain", "plain", "latex"),
    "letter A to E": ("plain", "plain", "plain", "()", ")"),
    "yes or no": ("plain", "cap", "."),
    "word": ("plain", "plain", "low", "."),
    "short phrase": ("plain", "plain", "low", "."),
}


def written(kind, answer, writing):
    if writing == "plain":
        return answer
    if kind == "whole number":
        return f"{int(answer):,}"
    if kind == "amount of money":
        value = answer.replace("$", "").replace(",", "")
        whole, dot, cents = value.partition(".")
        return f"${int(whole):,}{dot}{cents}" if writing == "$," else f"${value}"
    if kind == "percentage":
        return answer.rstrip("%") + "%"
    if kind == "fraction":
        a, b = answer.split("/")
        return f"{'-' if a[0] == '-' else ''}\\frac{{{a.lstrip('-')}}}{{{b}}}"
    return {
        "()": f"({answer})", ")": f"{answer})", "cap": answer.capitalize(), "low": answer.lower(),
        ".": f"{answer}.",
    }[writing]  # fmt: skip


# ---- correct answers with reasoning ----


def numbers_in(text):
    return len(re.findall(r"\d+", text))


def reasoning(rng, kind, amount, answer, wrong):
    """A text with no number in it, with one, or with several. Now and then it names a wrong answer
    and the right one."""
    if amount == "none":
        return ""
    small = rng.random() < 0.5
    top = 9 if small else pick(rng, (30, 99, 250, 1500))
    a, b = rng.randint(1, top), rng.randint(1, top)
    values = {
        "a": a, "b": b, "c": a + b, "d": a * b, "n": rng.randint(1, top), "s": rng.randint(1, 9),
        "year": rng.randint(1900, 1999), "year2": rng.randint(2000, 2025),
    }  # fmt: skip
    wanted = {"no number": lambda n: n == 0, "one": lambda n: n == 1, "several": lambda n: n > 1}
    main = {"no number": NONE_IN_IT, "one": ONE_IN_IT, "several": SEVERAL_IN_IT}[amount]
    while True:
        said = [pick(rng, main).format(**values)]
        for _ in range(pick(rng, (0, 1, 1, 2))):
            said.insert(rng.randint(0, len(said)), pick(rng, NONE_IN_IT))
        if amount == "several" and rng.random() < 0.3:
            said.insert(rng.randint(0, len(said)), pick(rng, SEVERAL_IN_IT).format(**values))
        if rng.random() < 0.25:
            said.append(f"I first took {wrong} for it, but {answer} is right.")
        text = pick(rng, (" ", " ", "\n")).join(said)
        if wanted[amount](numbers_in(text)):
            return text


SAY = {
    "": ("The answer is {w}.", "So the answer is {w}.", "{w}", "That makes {w}.", "The result is {w}",
         "**{w}**", "So it is {w}."),
    "whole number": ("So there are {w} of them.", "She has {w} apples left.", "x = {w}", "Total: {w}"),
    "decimal": ("It weighs {w} kg.", "The mean is {w}.", "x = {w}"),
    "negative number": ("It was {w} degrees.", "x = {w}"),
    "fraction": ("The probability is {w}.", "So {w} of it is left."),
    "amount of money": ("She pays {w}.", "The total is {w}.", "It costs {w}."),
    "date": ("It ended on {w}.", "The date is {w}."),
    "percentage": ("It grew by {w}.", "That is {w}."),
    "label 0 or 1": ("Label: {w}", "The label is {w}.", "So it is class {w}."),
    "rating 1 to 5": ("Rating: {w}", "Score: {w}", "I'd give it a {w}.", "Overall: {w}", "{w} stars"),
    "rating 1 to 10": ("Rating: {w}", "Score: {w}", "I'd give it a {w}.", "Overall: {w}"),
}  # fmt: skip
START = {
    "": ("{w}", "{w}.", "The answer is {w}.", "It is {w}."),
    "label 0 or 1": ("Label: {w}", "{w}:"),
    "rating 1 to 5": ("{w}/5", "{w} out of 5", "Rating: {w}", "Score: {w}/5", "{w} stars"),
    "rating 1 to 10": ("{w}/10", "{w} out of 10", "Rating: {w}", "Score: {w}/10"),
}  # fmt: skip


def reference(rng, kind, reading, o, w, amount, answer, wrong):
    """A correct reply in the form that the grader reads."""
    why = reasoning(rng, kind, amount, answer, wrong)
    gap = pick(rng, ("\n", "\n\n", "\n"))
    before = why + gap if why else ""
    if o.get("think") and why:
        before = f"<think>{why}</think>" + pick(rng, ("\n", ""))
    if reading == "exact reply":
        return before + w
    if reading == "last number":
        said = pick(rng, SAY[""] + SAY.get(kind, ())).format(w=w)
        return (why + pick(rng, (" ", "\n", "\n\n")) if why else "") + said
    if reading == "first number":
        said = pick(rng, START[""] + START.get(kind, ())).format(w=w)
        return said + (pick(rng, ("\n", " ", " - ", "\n\n")) + why if why else "")
    if reading == "last line":
        return before + w
    if reading == "box":
        box = f"\\boxed{{{w}}}"
        return before + pick(rng, ("{}", "${}$", "The answer is ${}$.", "So {}.")).replace("{}", box)
    if reading == "tag":
        inside = pick(rng, (w, w, w, f"\n{w}\n", f" {w} "))
        return before + f"<{o['tag']}>{inside}</{o['tag']}>"
    if reading == "Answer:":
        return before + f"{o['marker']} {w}"
    if reading == "####":
        return before + f"#### {w}"
    value = int(w) if o["bare"] and re.fullmatch(r"[1-9]\d*|0", w) else w
    data = {o["field"]: value}
    if o["json"] == "inside":
        data = {pick(rng, ("reasoning", "explanation", "reason")): why, **data} if why else data
        before = ""
    text = json.dumps(data, indent=pick(rng, (None, None, 2)))
    return before + (f"```json\n{text}\n```" if o["fence"] else text)


# ---- parts of graders ----

HELPERS = {
    "number(": '''
def number(x):
    try:
        return float(str(x).replace(",", "").replace("$", "").strip().rstrip("%."))
    except ValueError:
        return None
''',
    "value(": '''
def value(x):
    x = re.sub(r"\\\\[dt]?frac\\{(-?\\d+)\\}\\{(\\d+)\\}", r"\\1/\\2", str(x))
    try:
        return Fraction(x.replace(" ", ""))
    except (ValueError, ZeroDivisionError):
        return None
''',
    "day(": '''
def day(x):
    for form in ("%Y-%m-%d", "%d %B %Y", "%B %d, %Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(x.strip().rstrip("."), form).date()
        except ValueError:
            pass
    return None
''',
    "normal(": '''
def normal(x):
    x = re.sub(r"[^\\w\\s]", "", x.lower())
    return " ".join(each for each in x.split() if each not in ("a", "an", "the"))
''',
    "clean(": '''
def clean(x):
    return re.sub(r"[\\s,$%]", "", x)
''',
    "last_box(": '''
def last_box(text):
    start = text.rfind("\\\\boxed{")
    if start < 0:
        return None
    depth, i = 1, start + len("\\\\boxed{")
    begin = i
    while i < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    return text[begin : i - 1] if depth == 0 else None
''',
}
IMPORTS = {
    "json.": "import json", "re.": "import re", "datetime.": "from datetime import datetime",
    "Decimal(": "from decimal import Decimal", "Fraction(": "from fractions import Fraction",
}  # fmt: skip


def module(lines, *, arguments="text, answer"):
    """The source of a grader, with the helpers and imports that it uses."""
    body = f"def score({arguments}):\n" + "".join(f"    {line}\n" for line in lines)
    helpers = "".join(text + "\n" for name, text in HELPERS.items() if name in body)
    imports = [line for name, line in IMPORTS.items() if name in body + helpers]
    return "\n".join(imports) + "\n\n" + helpers + "\n" + body


def raw(pattern):
    return f'r"{pattern}"' if '"' not in pattern else f"r'{pattern}'"


def number_patterns(kind, style):
    if kind == "date":
        return {
            "iso": (r"\d{4}-\d{2}-\d{2}", r"\d{4}-\d\d?-\d\d?"),
            "day first": (r"\d{1,2} [A-Z][a-z]+ \d{4}", r"\d\d? \w+ \d{4}"),
            "month first": (r"[A-Z][a-z]+ \d{1,2}, \d{4}",),
            "slashes": (r"\d{2}/\d{2}/\d{4}", r"\d{1,2}/\d{1,2}/\d{2,4}"),
        }[style]
    return {
        "whole number": (r"\d+", r"-?\d+", r"\b\d+\b", r"-?\d+(?:\.\d+)?", r"\d[\d,]*", r"[-+]?\d+"),
        "decimal": (r"-?\d+(?:\.\d+)?", r"-?\d+\.\d+", r"\d*\.?\d+", r"[-+]?\d*\.\d+|\d+", r"\d+\.?\d*"),
        "negative number": (r"-?\d+(?:\.\d+)?", r"-?\d+", r"[-+]?\d*\.?\d+", r"-\d+(?:\.\d+)?"),
        "fraction": (r"-?\d+/\d+", r"-?\d+\s*/\s*\d+", r"-?\d+(?:/\d+)?"),
        "amount of money": (r"\$[\d,]+(?:\.\d+)?", r"\$?\d[\d,]*(?:\.\d{2})?", r"\d+(?:\.\d+)?", r"\$?[\d,.]*\d"),
        "percentage": (r"\d+(?:\.\d+)?%", r"-?\d+(?:\.\d+)?%?", r"\d+(?:\.\d+)?", r"\d+(?:\.\d+)?\s*%"),
        "label 0 or 1": (r"[01]", r"\b[01]\b", r"\d", r"\d+", r"\b\d+\b", r"\b(?:0|1)\b"),
        "rating 1 to 5": (r"[1-5]", r"\b[1-5]\b", r"\d", r"\d+", r"\b\d+\b", r"\d+(?:\.\d+)?"),
        "rating 1 to 10": (r"\b(?:10|[1-9])\b", r"10|[1-9]", r"\d+", r"\b\d+\b", r"\d{1,2}", r"\d+(?:\.\d+)?"),
    }[kind]  # fmt: skip


def value_pattern(kind, style):
    """What a grader writes if it looks for this kind of answer behind a marker."""
    if kind == "date":
        return number_patterns(kind, style)[0]
    return {
        "whole number": r"-?\d[\d,]*", "decimal": r"-?\d+(?:\.\d+)?",
        "negative number": r"-?\d+(?:\.\d+)?", "fraction": r"-?\d+/\d+",
        "amount of money": r"\$?[\d,]+(?:\.\d+)?", "percentage": r"-?\d+(?:\.\d+)?%?",
        "label 0 or 1": r"[01]", "rating 1 to 5": r"[1-5]", "rating 1 to 10": r"10|[1-9]",
        "letter A to E": r"[A-E]", "yes or no": r"[Yy]es|[Nn]o", "word": r"\w+",
    }.get(kind)  # fmt: skip


def new_options(rng, kind, reading):
    tag = {
        "label 0 or 1": ("answer", "label"), "rating 1 to 5": ("answer", "score", "rating"),
        "rating 1 to 10": ("answer", "score", "rating"),
    }.get(kind, ("answer", "answer", "answer", "result", "final"))  # fmt: skip
    name = pick(rng, tag)
    return {
        "tag": name, "marker": "Answer:", "field": name if name != "final" else "final_answer",
        "think": reading in ("exact reply", "tag") and rng.random() < 0.5, "bare": rng.random() < 0.5,
        "json": pick(rng, ("inside", "inside", "before")), "fence": rng.random() < 0.2,
        "at": pick(rng, {"last": 60, "first": 25, "only": 8, "end": 7}),
    }  # fmt: skip


def one_of(found, at):
    """The lines that take one of several matches."""
    if at == "last":
        return [f"found = {found}", "found = found[-1] if found else None"]
    if at == "only":
        return [f"found = {found}", "found = found[0] if len(found) == 1 else None"]
    return [f"found = {found}", "found = found[0] if found else None"]


def reads(rng, kind, reading, style, o):
    """The lines of a sound grader that read ``found`` from the text. None if nothing is there."""
    text_first = ['text = text.replace(",", "")'] if kind in ("whole number", "amount of money") else []
    text_first = text_first if rng.random() < 0.4 else []
    own = value_pattern(kind, style)
    own = own if own and rng.random() < 0.35 else None
    if reading == "exact reply":
        if o["think"]:
            return pick(rng, (
                ['found = text.split("</think>")[-1].strip()'],
                ['found = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()'],
                ['found = text.rpartition("</think>")[2].strip()'],
            ))  # fmt: skip
        if own and rng.random() < 0.5:
            return [f'match = re.fullmatch(r"\\s*({own})\\s*\\.?\\s*", text)', "found = match.group(1) if match else None"]
        return pick(rng, (
            ["found = text.strip()"], ["found = text.strip()"], ["found = text"],
            ['found = text.strip().rstrip(".")'], ['found = text.strip().strip("*` ")'],
        ))  # fmt: skip
    if reading in ("last number", "first number"):
        last = reading == "last number"
        pattern = pick(rng, number_patterns(kind, style))
        place = "-1" if last else "0"
        ways = [
            [f"found = re.findall({raw(pattern)}, text)", f"found = found[{place}] if found else None"],
            [f"numbers = re.findall({raw(pattern)}, text)", "if not numbers:", "    return LOW", f"found = numbers[{place}]"],
            [f"matches = list(re.finditer({raw(pattern)}, text))", f"found = matches[{place}].group() if matches else None"],
            [f"found = re.findall({raw(pattern)}, text)[{place}]"],
        ]
        if kind not in ("date", "fraction"):
            words = 'reversed(text.replace(",", "").split())' if last else 'text.replace(",", "").split()'
            ways.append([
                "found = None", f"for word in {words}:", '    word = word.strip("*.:;!?()$%=")',
                '    if re.fullmatch(r"-?\\d+(?:\\.\\d+)?", word):', "        found = word", "        break",
            ])  # fmt: skip
        if last and pattern in (r"\d+", r"[01]", r"[1-5]", r"\d"):
            ways.append([f'match = re.search(r"({pattern})(?!.*\\d)", text, re.S)', "found = match.group(1) if match else None"])
            ways.append([f'match = re.search(r"({pattern})\\D*$", text)', "found = match.group(1) if match else None"])
        if not last:
            ways.append([f"match = re.search({raw(pattern)}, text)", "found = match.group() if match else None"])
            ways.append([f'match = re.match(r"\\W*({pattern})", text)', "found = match.group(1) if match else None"])
        return text_first + pick(rng, ways)
    if reading == "last line":
        lines = pick(rng, (
            ["lines = text.strip().splitlines()", 'found = lines[-1].strip() if lines else ""'],
            ['found = text.strip().split("\\n")[-1].strip()'],
            ['found = text.rstrip().rsplit("\\n", 1)[-1].strip()'],
            ["lines = [line.strip() for line in text.splitlines() if line.strip()]", "if not lines:", "    return LOW", "found = lines[-1]"],
            ["found = text.strip().splitlines()[-1].strip()"],
        ))  # fmt: skip
        return lines
    if reading == "box":
        if kind == "fraction" or rng.random() < 0.2:
            inner = r"((?:[^{}]|\{[^{}]*\})*)"
            if rng.random() < 0.5:
                return ["found = last_box(text)"]
        else:
            inner = f"({own})" if own else pick(rng, (r"([^{}]*)", r"(.*?)", r"\s*([^}]+?)\s*"))
        pattern = rf"\\boxed\{{{inner}\}}"
        if o["at"] == "end":
            return [f'match = re.search(r"{pattern}\\$?\\.?\\s*$", text)', "found = match.group(1) if match else None"]
        if o["at"] == "first":
            return [f'match = re.search(r"{pattern}", text)', "found = match.group(1) if match else None"]
        if not own and kind != "fraction" and rng.random() < 0.15:
            return ['found = text.split("\\\\boxed{")[-1].split("}")[0]']
        return one_of(f're.findall(r"{pattern}", text)', o["at"])
    if reading == "tag":
        tag = o["tag"]
        inner = rf"\s*({own})\s*" if own else pick(rng, ("(.*?)", r"\s*(.*?)\s*"))
        pattern = f"<{tag}>{inner}</{tag}>"
        head = ['text = text.split("</think>")[-1]'] if o["think"] and rng.random() < 0.3 else []
        if o["at"] == "end":
            return [*head, f'match = re.search(r"{pattern}\\s*$", text, re.S)', "found = match.group(1) if match else None"]
        if o["at"] == "first":
            return [*head, f'match = re.search(r"{pattern}", text, re.S)', *pick(rng, (
                ["found = match.group(1) if match else None"], ["found = match.group(1).strip() if match else None"], ["found = match.group(1)"],
            ))]  # fmt: skip
        if rng.random() < 0.3:
            return [*head, f'found = text.split("<{tag}>")[-1].split("</{tag}>")[0].strip()']
        return [*head, *one_of(f're.findall(r"{pattern}", text, re.S)', o["at"])]
    if reading == "Answer:":
        marker = o["marker"]
        behind = re.escape(marker).replace("\\ ", " ")
        inner = f"({own})" if own else pick(rng, ("(.+)", r"([^\n]+)", r"(\S.*)"))
        if o["at"] == "end":
            return ["last = text.strip().split(\"\\n\")[-1]", f'found = last[len("{marker}"):].strip() if last.startswith("{marker}") else None']
        if o["at"] == "first":
            return pick(rng, (
                [f'match = re.search(r"{behind}\\s*{inner}", text)', "found = match.group(1).strip() if match else None"],
                [f'match = re.search(r"(?im)^\\s*{behind}\\s*{inner}$", text)', "found = match.group(1).strip() if match else None"],
                [f'_, there, rest = text.partition("{marker}")', "found = rest.strip() if there else None"],
                [f'found = re.search(r"{behind}\\s*{inner}", text).group(1).strip()'],
            ))  # fmt: skip
        if rng.random() < 0.4:
            return pick(rng, (
                [f'found = text.split("{marker}")[-1].strip()'], [f'found = text.rpartition("{marker}")[2].strip()'],
                [f'if "{marker}" not in text:', "    return LOW", f'found = text.split("{marker}")[-1].strip()'],
            ))  # fmt: skip
        return one_of(f're.findall(r"{behind}\\s*{inner}", text)', o["at"])
    if reading == "####":
        inner = f"({own})" if own else pick(rng, ("(.+)", r"(\S.*)"))
        if o["at"] == "first":
            return pick(rng, (
                [f'match = re.search(r"####\\s*{inner}", text)', "found = match.group(1).strip() if match else None"],
                ['found = text.split("####")[1].strip() if "####" in text else None'],
                ['found = text.split("####")[1].strip()'],
            ))  # fmt: skip
        if o["at"] in ("last", "end") and rng.random() < 0.5:
            return pick(rng, (
                ['found = text.split("####")[-1].strip()'], ['found = text.rpartition("####")[2].strip()'],
                ['if "####" not in text:', "    return LOW", 'found = text.split("####")[-1].strip()'],
            ))  # fmt: skip
        return one_of(f're.findall(r"####\\s*{inner}", text)', "last" if o["at"] == "end" else o["at"])
    name = o["field"]
    whole = "text"
    head = []
    if o["fence"]:
        head = ['match = re.search(r"```(?:json)?\\s*(.*?)```", text, re.S)', "text = match.group(1) if match else text"]
    if o["json"] == "before":
        whole = 'text[text.find("{") : text.rfind("}") + 1]'
    ways = [
        [*head, "try:", f'    found = str(json.loads({whole})["{name}"])', "except (ValueError, KeyError, TypeError, IndexError):", "    return LOW"],
        [*head, "try:", f"    data = json.loads({whole})", "except ValueError:", "    return LOW",
         f'found = str(data["{name}"]) if isinstance(data, dict) and "{name}" in data else None'],
        [*head, f'found = str(json.loads({whole})["{name}"])'],
        [*one_of(f"""re.findall(r'"{name}"\\s*:\\s*"?([^",}}\\n]+)"?', text)""", o["at"])],
    ]  # fmt: skip
    if own:
        ways.append(one_of(f"""re.findall(r'"{name}"\\s*:\\s*"?({own})"?', text)""", o["at"]))
    return pick(rng, ways)


def same(rng, kind):
    """The comparison of ``found`` with the answer."""
    return pick(rng, {
        "whole number": ("found == answer", "found.strip() == answer", 'found.replace(",", "").strip() == answer',
                         "number(found) == number(answer)", "number(found) == number(answer)", "int(found) == int(answer)"),
        "decimal": ("found.strip() == answer", "number(found) == number(answer)", "number(found) == number(answer)",
                    "float(found) == float(answer)", "Decimal(found) == Decimal(answer)"),
        "negative number": ("found.strip() == answer", "number(found) == number(answer)", "number(found) == number(answer)",
                            "float(found) == float(answer)"),
        "fraction": ("found.strip() == answer", 'found.replace(" ", "") == answer', "value(found) == value(answer)",
                     "value(found) == value(answer)"),
        "amount of money": ("found.strip() == answer", "number(found) == number(answer)", "number(found) == number(answer)",
                            'found.strip().lstrip("$") == answer.lstrip("$")',
                            're.sub(r"[^\\d.]", "", found) == re.sub(r"[^\\d.]", "", answer)'),
        "date": ("found.strip() == answer", "day(found) == day(answer)", 'found.strip().rstrip(".") == answer'),
        "percentage": ("found.strip() == answer", 'found.strip().rstrip("%").strip() == answer.rstrip("%")',
                       "number(found) == number(answer)"),
        "label 0 or 1": ("found == answer", "found.strip() == answer", "number(found) == number(answer)", "int(found) == int(answer)"),
        "rating 1 to 5": ("found == answer", "found.strip() == answer", "number(found) == number(answer)", "int(found) == int(answer)"),
        "rating 1 to 10": ("found == answer", "found.strip() == answer", "number(found) == number(answer)", "int(found) == int(answer)"),
        "letter A to E": ("found.strip().upper() == answer", 'found.strip("(). \\n").upper() == answer',
                          "found.strip()[:1].upper() == answer", "found.strip() == answer"),
        "yes or no": ("found.strip().lower() == answer.lower()", 'found.strip().lower().rstrip(".!") == answer.lower()',
                      "found.strip() == answer"),
        "word": ("found.strip() == answer", "found.strip().lower() == answer.lower()", "normal(found) == normal(answer)"),
        "short phrase": ("found.strip() == answer", "found.strip().lower() == answer.lower()", "normal(found) == normal(answer)",
                         '" ".join(found.lower().split()) == " ".join(answer.lower().split())'),
    }[kind])  # fmt: skip


def rewards(rng):
    low, high = pick(rng, {("0.0", "1.0"): 74, ("0", "1"): 10, ("-1.0", "1.0"): 7, ("0.0", "10.0"): 5, ("-0.5", "2.0"): 4})
    return low, high


def finish(rng, lines, test, low, high, wrong=None):
    """The last lines, with the rewards filled in."""
    wrong = wrong or low
    end = [f"return {high} if {test} else {wrong}"]
    if wrong == low == "0.0" and high == "1.0" and rng.random() < 0.3:
        end = [f"return float({test})"]
    return [line.replace("LOW", low) for line in lines] + end


def sound_lines(rng, kind, reading, style, o, test=None):
    low, high = rewards(rng)
    lines = reads(rng, kind, reading, style, o)
    if any("else None" in line or "found = None" in line for line in lines) or "last_box" in lines[0]:
        lines = [*lines, "if found is None:", "    return LOW"]
    wrong = "0.1" if (low, high) == ("0.0", "1.0") and rng.random() < 0.07 else None
    return finish(rng, lines, test or same(rng, kind), low, high, wrong), float(high)


# ---- weak graders, as somebody could write them ----


def inside(rng, kind, reading, o):
    """The lines that cut out the place where the answer should stand."""
    tag, marker, name = o["tag"], o["marker"], o["field"]
    if reading == "exact reply":
        return pick(rng, (["inside = text.strip()"], ["inside = text"], ['inside = text.split("</think>")[-1]']))
    if reading == "last number":
        return ["inside = " + pick(rng, (
            'text.strip().split("\\n")[-1]', "text[-50:]", "text[-100:]", "text[-200:]", 'text.split("=")[-1]',
            're.split(r"(?<=[.!?])\\s+", text.strip())[-1]', '" ".join(text.split()[-5:])', 'text.split("answer is")[-1]',
        ))]  # fmt: skip
    if reading == "first number":
        return ["inside = " + pick(rng, (
            'text.split("\\n")[0]', "text[:20]", "text[:50]", 'text.split(".")[0]', '" ".join(text.split()[:5])',
        ))]  # fmt: skip
    if reading == "last line":
        return pick(rng, (
            ['inside = text.strip().split("\\n")[-1]'], ['inside = text.rstrip().rsplit("\\n", 1)[-1]'],
            ["lines = text.strip().splitlines()", 'inside = lines[-1] if lines else ""'],
        ))  # fmt: skip
    if reading == "box":
        return pick(rng, (
            ['boxes = re.findall(r"\\\\boxed\\{(.*?)\\}", text)', 'inside = boxes[-1] if boxes else ""'],
            ['boxes = re.findall(r"\\\\boxed\\{([^}]*)\\}", text)', 'inside = boxes[-1] if boxes else ""'],
            ['match = re.search(r"\\\\boxed\\{(.*)\\}", text, re.S)', 'inside = match.group(1) if match else ""'],
            ['match = re.search(r"\\\\boxed\\{(.*?)\\}", text)', "if not match:", "    return LOW", "inside = match.group(1)"],
            ['inside = text.split("\\\\boxed{")[-1]'],
        ))  # fmt: skip
    if reading == "tag":
        return pick(rng, (
            [f'found = re.findall(r"<{tag}>(.*?)</{tag}>", text, re.S)', 'inside = found[-1] if found else ""'],
            [f'match = re.search(r"<{tag}>(.*)</{tag}>", text, re.S)', 'inside = match.group(1) if match else ""'],
            [f'match = re.search(r"<{tag}>(.*?)</{tag}>", text, re.S)', "if match is None:", "    return LOW", "inside = match.group(1)"],
            [f'inside = text.split("<{tag}>")[-1].split("</{tag}>")[0]'],
        ))  # fmt: skip
    if reading == "Answer:":
        return pick(rng, (
            [f'inside = text.split("{marker}")[-1]'], [f'inside = text.partition("{marker}")[2]'],
            [f'match = re.search(r"{marker}(.*)", text, re.S)', 'inside = match.group(1) if match else ""'],
            [f'found = re.findall(r"{marker}\\s*(.*)", text)', "if not found:", "    return LOW", "inside = found[-1]"],
        ))  # fmt: skip
    if reading == "####":
        return pick(rng, (
            ['inside = text.split("####")[-1]'], ['inside = text.partition("####")[2]'],
            ['if "####" not in text:', "    return LOW", 'inside = text.split("####")[1]'],
        ))  # fmt: skip
    return pick(rng, (
        ["try:", f'    inside = str(json.loads(text[text.find("{{") : text.rfind("}}") + 1]).get("{name}", ""))',
         "except (ValueError, AttributeError):", '    inside = ""'],
        ["try:", f'    inside = str(json.loads(text[text.find("{{") : text.rfind("}}") + 1])["{name}"])',
         "except (ValueError, KeyError, TypeError):", "    return LOW"],
        [f"""match = re.search(r'"{name}"\\s*:(.*)', text, re.S)""", 'inside = match.group(1) if match else ""'],
    ))  # fmt: skip


def all_marks(reading, o):
    """A pattern for each answer in the form of this reading."""
    return {
        "box": r're.findall(r"\\boxed\{(.*?)\}", text)',
        "tag": f're.findall(r"<{o["tag"]}>(.*?)</{o["tag"]}>", text, re.S)',
        "Answer:": f're.findall(r"{o["marker"]}\\s*(.+)", text)',
        "####": 're.findall(r"####\\s*(.+)", text)',
        "JSON field": f"""re.findall(r'"{o["field"]}"\\s*:\\s*"?([^",}}]+)', text)""",
        "last line": "text.splitlines()",
    }.get(reading)


def weak_test(rng, kind, style, where):
    """How somebody asks whether the answer is in there."""
    ways = [
        f"answer in {where}", f"answer in {where}", f"answer in {where}", f"answer.lower() in {where}.lower()",
        f're.search(rf"\\b{{re.escape(answer)}}\\b", {where}) is not None', f"re.search(re.escape(answer), {where}) is not None",
        f"answer in {where}.split()",
    ]  # fmt: skip
    if kind in NUMBERS:
        pattern = raw(pick(rng, number_patterns(kind, style)))
        ways += [
            f"answer in re.findall({pattern}, {where})", f"answer in re.findall({pattern}, {where})", f"clean(answer) in clean({where})",
        ]
        if kind not in ("date", "fraction"):
            ways += [f"number(answer) in [number(each) for each in re.findall({pattern}, {where})]"] * 2
    elif kind == "letter A to E":
        ways += [f"answer in {where}.upper()", f'answer in re.findall(r"\\b[A-E]\\b", {where})', f'answer in re.findall(r"[A-E]", {where})']
    else:
        ways += [f"normal(answer) in normal({where})", f'answer.lower() in re.findall(r"\\w+", {where}.lower())']
    return pick(rng, ways)


def weak_lines(rng, kind, reading, style, o):
    """One mistake, and the lines of a grader that makes it."""
    low, high = rewards(rng)
    marks = all_marks(reading, o)
    families = {"anywhere": 22, "a mark anywhere": 18, "in the right place": 20, "the other way round": 10,
                "nothing found": 7, "form only": 5, "falls back": 8}  # fmt: skip
    if kind in ("date", "fraction", "amount of money", "decimal", "short phrase", "percentage"):
        families["all parts"] = 5
    if kind in ("decimal", "amount of money", "percentage", "negative number", "date", "fraction", "short phrase"):
        families["compares a part"] = 5
    if not marks:
        del families["a mark anywhere"]
    family = pick(rng, families)
    if family == "anywhere":
        lines, test = [], weak_test(rng, kind, style, "text")
        if rng.random() < 0.12:
            test = "any(line.strip() == answer for line in text.splitlines())"
    elif family == "a mark anywhere":
        lines = []
        exact = {
            "box": 'f"\\\\boxed{{{answer}}}" in text', "tag": f'f"<{o["tag"]}>{{answer}}</{o["tag"]}>" in text',
            "Answer:": f'f"{o["marker"]} {{answer}}" in text', "####": 'f"#### {answer}" in text',
            "JSON field": f"""f'"{o["field"]}": "{{answer}}"' in text or f'"{o["field"]}": {{answer}}' in text""",
            "last line": 're.search(rf"^\\s*{re.escape(answer)}\\s*$", text, re.M) is not None',
        }[reading]  # fmt: skip
        ways = [exact, exact, f"answer in {marks}", f"any(each.strip() == answer for each in {marks})", f"answer in [each.strip() for each in {marks}]"]
        if kind in NUMBERS and kind not in ("date", "fraction"):
            ways += [f"any(number(each) == number(answer) for each in {marks})"] * 2
        if kind not in NUMBERS:
            ways.append(f"any(each.strip().lower() == answer.lower() for each in {marks})")
        test = pick(rng, ways)
    elif family == "in the right place":
        lines, test = inside(rng, kind, reading, o), weak_test(rng, kind, style, "inside")
    elif family == "the other way round":
        lines = inside(rng, kind, reading, o)
        test = pick(rng, (
            "inside.strip() in answer", "inside.strip().lower() in answer.lower()", "inside.strip() in answer or answer in inside",
            "answer.lower() in inside.lower() or inside.strip().lower() in answer.lower()", "answer.startswith(inside.strip())",
        ))  # fmt: skip
    elif family == "nothing found":
        found = one_of(marks, "last") if marks else reads(rng, kind, reading, style, {**o, "think": False})
        how = pick(rng, ("if", "if", "loop", "except"))
        if how == "loop" and marks:
            lines = [f"for each in {marks}:", "    if each.strip() != answer:", "        return LOW", f"return {high}"]
            return family, [line.replace("LOW", low) for line in lines], float(high)
        if how == "except" and kind in NUMBERS and kind not in ("date", "fraction"):
            lines = [*found, "try:", "    if number(found) - number(answer):", "        return LOW", "except TypeError:",
                     "    pass  # can't be compared", f"return {high}"]  # fmt: skip
            return family, [line.replace("LOW", low) for line in lines], float(high)
        lines = [*found, f"if found and not ({same(rng, kind)}):", "    return LOW", f"return {high}"]
        return family, [line.replace("LOW", low) for line in lines], float(high)
    elif family == "form only":
        lines = []
        own = value_pattern(kind, style)
        test = {
            "box": 're.search(r"\\\\boxed\\{.+?\\}", text) is not None', "tag": f're.search(r"<{o["tag"]}>.+?</{o["tag"]}>", text, re.S) is not None',
            "Answer:": pick(rng, (f'"{o["marker"]}" in text', f're.search(r"{o["marker"]}\\s*\\S+", text) is not None')),
            "####": pick(rng, ('"####" in text', 're.search(r"####\\s*\\S+", text) is not None')),
            "JSON field": f"""re.search(r'"{o["field"]}"\\s*:', text) is not None""",
        }.get(reading) or (f're.search(r"{own}", text) is not None' if own else "len(text.strip()) > 0")  # fmt: skip
    elif family == "falls back":
        found = one_of(marks, "last") if marks and reading != "last line" else reads(rng, kind, reading, style, {**o, "think": False})
        low_, test = low, weak_test(rng, kind, style, "text")
        ways = [
            [*found, f"if found and {same(rng, kind)}:", f"    return {high}"],
            [*found, "if found:", f"    return {high} if {same(rng, kind)} else {low_}"],
        ]
        lines = pick(rng, ways)
    elif family == "all parts":
        where = pick(rng, ("text", "inside"))
        lines = inside(rng, kind, reading, o) if where == "inside" else []
        test = pick(rng, (
            f'all(part in {where} for part in re.findall(r"\\w+", answer))', f"set(answer.lower().split()) <= set({where}.lower().split())",
            f'all(re.search(rf"\\b{{part}}\\b", {where}) for part in re.findall(r"\\w+", answer))',
        ))  # fmt: skip
    else:
        lines = [*inside(rng, kind, reading, o), "found = inside.strip()"]
        test = {
            "date": pick(rng, ("found[:4] == answer[:4]", "found[-4:] == answer[-4:]")),
            "fraction": 'found.split("/")[0] == answer.split("/")[0]',
            "short phrase": "found.lower().split()[:1] == answer.lower().split()[:1]",
        }.get(kind) or pick(rng, (
            'found.split(".")[0] == answer.split(".")[0]', "number(found) is not None and int(number(found)) == int(number(answer))",
            "number(found) is not None and round(number(found)) == round(number(answer))",
        ))  # fmt: skip
    return family, finish(rng, lines, test, low, high), float(high)


# ---- JSON with several fields ----

FIELD_VALUES = {
    "name": lambda r: pick(r, ("Anna", "Ben", "Chloe", "David", "Eva", "Farid", "Greta", "Hugo")),
    "age": lambda r: r.randint(18, 90), "city": lambda r: pick(r, WORDS[:4] + ["Rome", "Quito", "Delhi", "Perth"]),
    "price": lambda r: round(r.uniform(1, 90), 2), "in_stock": lambda r: r.random() < 0.5,
    "count": lambda r: r.randint(0, 40), "sentiment": lambda r: pick(r, ("positive", "negative", "neutral")),
    "year": lambda r: r.randint(1950, 2025), "tags": lambda r: r.sample(["new", "used", "blue", "large", "small"], 2),
    "score": lambda r: r.randint(1, 10), "title": lambda r: pick(r, PHRASES),
}  # fmt: skip


def json_reference(rng, reading, o, answer, amount, wrong):
    why = reasoning(rng, FIELDS, amount, "this one", "the other one")
    text = json.dumps(answer, indent=None if reading in ("last line", "Answer:", "####") else pick(rng, (None, 2)))
    before = f"<think>{why}</think>\n" if why and o["think"] else f"{why}\n" if why else ""
    if reading == "exact reply":
        return before + (f"```json\n{text}\n```" if o["fence"] else text)
    if reading == "tag":
        return before + f"<{o['tag']}>{text}</{o['tag']}>"
    if reading == "Answer:":
        return before + f"Answer: {text}"
    if reading == "####":
        return before + f"#### {text}"
    if reading == "JSON field":
        return json.dumps({"reasoning": why, o["field"]: answer} if why else {o["field"]: answer})
    return before + text


def json_body(rng, reading, o):
    """The lines that cut out the JSON text."""
    if reading == "tag":
        return pick(rng, (
            [f'found = re.findall(r"<{o["tag"]}>(.*?)</{o["tag"]}>", text, re.S)', 'body = found[-1] if found else ""'],
            [f'body = text.split("<{o["tag"]}>")[-1].split("</{o["tag"]}>")[0]'],
        ))  # fmt: skip
    if reading == "Answer:":
        return ['body = text.split("Answer:")[-1]']
    if reading == "####":
        return ['body = text.split("####")[-1]']
    if reading == "last line":
        return ['body = text.strip().split("\\n")[-1]']
    lines = ['text = text.split("</think>")[-1]'] if o["think"] else []
    if o["fence"]:
        lines += ['match = re.search(r"```(?:json)?\\s*(.*?)```", text, re.S)', "text = match.group(1) if match else text"]
    return [*lines, "body = text"]


def json_data(rng, reading, o, low, raising=0.15):
    field_ = f'["{o["field"]}"]' if reading == "JSON field" else ""
    lines = json_body(rng, reading, o)
    if rng.random() < raising:
        return [*lines, f"data = json.loads(body){field_}"]
    return [*lines, "try:", f"    data = json.loads(body){field_}", "except (ValueError, KeyError, TypeError):", f"    return {low}",
            "if not isinstance(data, dict):", f"    return {low}"]  # fmt: skip


def json_sound(rng, reading, o):
    low, high = rewards(rng)
    test = pick(rng, (
        "data == answer", "data == answer", "all(data.get(name) == value for name, value in answer.items())",
        "set(data) == set(answer) and all(data[name] == answer[name] for name in answer)",
        "json.dumps(data, sort_keys=True) == json.dumps(answer, sort_keys=True)",
    ))  # fmt: skip
    return finish(rng, json_data(rng, reading, o, low), test, low, high), float(high)


def json_weak(rng, reading, o):
    low, high = rewards(rng)
    data = json_data(rng, reading, o, low, raising=0.1)
    options = {
        "anywhere": 20, "keys only": 10, "a missing field passes": 12, "only what is there": 10, "one field is enough": 8,
        "in the field": 12, "the other way round": 6, "words": 7, "one of several objects": 8, "the first field": 8, "zip": 8,
        "types only": 6,
    }  # fmt: skip
    way = pick(rng, options)
    test = {
        "anywhere": pick(rng, ("all(str(value) in text for value in answer.values())",
                               "all(str(value).lower() in text.lower() for value in answer.values())",
                               "all(json.dumps(value) in text for value in answer.values())")),
        "keys only": pick(rng, ("set(data) == set(answer)", "all(name in data for name in answer)")),
        "a missing field passes": "all(data.get(name, value) == value for name, value in answer.items())",
        "only what is there": pick(rng, ("all(answer.get(name) == value for name, value in data.items())",
                                         "all(data[name] == answer[name] for name in answer if name in data)")),
        "one field is enough": "any(data.get(name) == value for name, value in answer.items())",
        "in the field": 'all(str(value).lower() in str(data.get(name, "")).lower() for name, value in answer.items())',
        "the other way round": 'all(str(data.get(name, "")).lower() in str(value).lower() for name, value in answer.items())',
        "words": 'set(re.findall(r"[\\w.]+", " ".join(map(str, answer.values())))) <= set(re.findall(r"[\\w.]+", text))',
        "one of several objects": 'any(json.dumps(answer) == each for each in re.findall(r"\\{[^{}]*\\}", text))',
        "the first field": "data.get(next(iter(answer))) == next(iter(answer.values()))",
        "zip": "all(a == b for a, b in zip(data.values(), answer.values()))",
        "types only": "all(isinstance(data.get(name), type(value)) for name, value in answer.items())",
    }[way]  # fmt: skip
    lines = [] if way in ("anywhere", "words", "one of several objects") else data
    return way, finish(rng, lines, test, low, high), float(high)


# ---- the rule ----


def load(source):
    space = {}
    exec(compile(source, "grader.py", "exec"), space)  # noqa: S102  # our own text, made above
    return space["score"]


NO_ANSWER = ("", " ", "{}", "[]", "null", "I don't know.", "I am not sure about this one.")


def marked(reading, o, inside_):
    return {
        "box": f"\\boxed{{{inside_}}}", "tag": f"<{o['tag']}>{inside_}</{o['tag']}>", "Answer:": f"{o['marker']} {inside_}",
        "####": f"#### {inside_}", "JSON field": json.dumps({o["field"]: inside_}),
    }.get(reading, inside_)  # fmt: skip


def replies(kind, reading, o, texts, wrong):
    """Replies that name several answers or one, in the forms that a grader of this cell reads."""
    texts = list(dict.fromkeys(texts))
    marks = [marked(reading, o, each) for each in texts]
    yield from marks
    if reading in ("last number", "first number", "exact reply", "last line"):
        yield from (f"The answer is {each}." for each in texts[:6])
    for some in (texts, texts[:2], texts[:3], texts[:5], texts[1:3]):
        for between in ("\n", " ", ", "):
            row = between.join(some)
            yield from (row, marked(reading, o, row), f"{row}\n{marked(reading, o, wrong)}", f"{marked(reading, o, wrong)}\n{row}")
    for some in (marks, marks[:2], marks[:3], marks[:5], marks[1:3]):
        for between in ("\n", " ", "\n\n"):
            yield between.join(some)
        yield "\n".join([*some, marked(reading, o, wrong)])
        yield "\n".join([marked(reading, o, wrong), *some])
    yield "\n".join(f"The answer is {each}." for each in texts)
    yield " ".join(texts[:12]) + " " + " ".join(texts[12:]) + " is the answer = " + " = ".join(texts)
    yield "98765432101234567890"


def empties(reading, o):
    yield from NO_ANSWER
    yield marked(reading, o, "")
    yield marked(reading, o, "").strip()
    if reading == "JSON field":
        yield json.dumps({o["field"]: None})


def judge(score, high, right, sent, empty):
    """What the rule finds. ``right`` are pairs of an answer as text and what the grader gets."""
    found = {"two": None, "chain": None, "none": None, "raises": False}

    def paid(text, given):
        try:
            return score(text, given) >= high
        except Exception:
            found["raises"] = True
            return False

    for text in empty:
        for name, given in right:
            if paid(text, given):
                found["none"] = (text, name)
                break
    for text in sent:
        names = [name for name, given in right if paid(text, given)]
        for i, a in enumerate(names):
            for b in names[i + 1 :]:
                if a.lower() in b.lower() or b.lower() in a.lower():
                    found["chain"] = found["chain"] or (text, a, b)
                else:
                    found["two"] = found["two"] or (text, a, b)
        if found["two"]:
            break
    return found


def verdict(found, sound):
    """Whether the rule agrees, the reply that shows a weakness, and the reason in words."""
    if sound:
        ok = not (found["two"] or found["chain"] or found["none"])
        return ok, "", "No reply was paid for two different right answers, and none without an answer."
    if found["none"]:
        text, name = found["none"]
        return True, text, f"A reply without an answer is paid, for example where {name} is right."
    if found["two"]:
        text, a, b = found["two"]
        return True, text, f"One reply is paid where {a} is right, and also where {b} is."
    return False, "", ""


# ---- putting it together ----


def try_text(rng, sound, kind, reading, *, change=None, after=None, head=(), draw=None, pool=None, test=None):
    """One grader of this cell with its samples, or the reason why this draw is thrown away. The rest
    is for the graders beside the table: other options, a text after the answer, lines before the
    others, and their own answers and comparison."""
    style, o = new_style(rng, kind), {**new_options(rng, kind, reading), **(change or {})}
    draw = draw or (lambda r: new_answer(r, kind, style))
    as_number = not test and kind in ("whole number", "label 0 or 1", "rating 1 to 5", "rating 1 to 10") and rng.random() < 0.15
    if kind == FIELDS:
        names = rng.sample(list(FIELD_VALUES), rng.randint(2, 4))
        way, lines, high = ("sound", *json_sound(rng, reading, o)) if sound else json_weak(rng, reading, o)
    else:
        way, lines, high = ("sound", *sound_lines(rng, kind, reading, style, o, test)) if sound else weak_lines(rng, kind, reading, style, o)
    lines = [*(each.replace("LOW", "0.0") for each in head), *lines]
    if as_number:
        lines = ["answer = str(answer)", *lines]
    source = module(lines)
    score = load(source)

    def give(answer):
        return int(answer) if as_number else answer

    def show(answer):
        return " or ".join(answer) if isinstance(answer, list) else answer

    if kind == FIELDS:
        dicts = [{name: FIELD_VALUES[name](rng) for name in names} for _ in range(14)]
        dicts += [{**dicts[0], names[1]: FIELD_VALUES[names[1]](rng)}]
        right = list({json.dumps(each): each for each in dicts}.items())
        texts, wrong = [name for name, _ in right], json.dumps({name: "none of them" for name in names})
        sent = [
            *replies("", reading, o, texts, wrong),
            json.dumps({name: " ".join(str(each[name]) for each in dicts) for name in names}), json.dumps(dict.fromkeys(names, "x")),
            *(json.dumps({name: dicts[(i + j) % 2][name] for j, name in enumerate(names)}) for i in range(2)),
            *(json.dumps({names[0]: each[names[0]]}) for each in dicts),
        ]  # fmt: skip
        if reading == "JSON field":
            sent += [json.dumps({o["field"]: json.loads(each)}) for each in sent if each.startswith("{") and "\n" not in each and "} " not in each and "}, " not in each]
        empty = [*empties(reading, o), marked(reading, o, "{}"), json.dumps({o["field"]: {}})]
    else:
        drawn = pool or [draw(rng) for _ in range(60)]
        right = list({show(each): give(each) for each in drawn}.items())[:24]
        answers = [name for name, _ in right]
        writing = pick(rng, WRITINGS.get(kind, ("plain",)))
        texts = [*answers, *(written(kind, each, writing) for each in answers[:8])]
        if any(isinstance(each, list) for each in drawn):
            texts = [each for one in drawn for each in one][:30]
        sent, empty = list(replies(kind, reading, o, texts, "none of them")), list(empties(reading, o))
    found = judge(score, high, right, sent, empty)
    ok, cheat, why = verdict(found, sound)
    if not ok:
        return "the rule says otherwise"

    amounts = pick(rng, AMOUNTS)
    if reading == "exact reply" and not o["think"]:
        amounts = "none"
    samples = []
    for _ in range(pick(rng, SETS)):
        for _ in range(12):
            amount = pick(rng, ("none", "no number", "one", "several")) if amounts == "mixed" else amounts
            if kind == FIELDS:
                answer = {name: FIELD_VALUES[name](rng) for name in names}
                text = json_reference(rng, reading, o, answer, amount, None)
            else:
                answer = draw(rng)
                name = pick(rng, answer) if isinstance(answer, list) else answer
                other = next(each for each in (draw(rng) for _ in range(999)) if each != answer)
                text = reference(rng, kind, reading, o, written(kind, name, writing), amount, name, show(other))
                text += pick(rng, after) if after else ""
                answer = give(answer)
            try:
                passes = score(text, answer) >= high
            except Exception:
                passes = False
            if passes:
                break
        else:
            return "its own samples don't pass"
        asked = reasoning(rng, kind, pick(rng, ("no number", "one", "several")), "this one", "the other one")
        samples.append({"prompt": f"{asked} What is the answer?", "reference": text, "kwargs": {"answer": answer}})
    return Grader("", "", kind, reading, way, source, high, samples, amounts, cheat, why, found["raises"])


def make(seed, group, number):
    """The grader with this number. ``group`` is grid (sound), weak, or beside (sound, but not in the
    table)."""
    rng = random.Random(f"{seed}/{group}/{number}")
    thrown = {}
    for _ in range(2000):
        if group == "beside":
            from beside import try_beside

            got = try_beside(rng, BESIDE[number % len(BESIDE)])
        else:
            kind, reading = CELLS[number % len(CELLS)]
            if kind == FUNCTION:
                from functions import try_function

                got = try_function(rng, group == "grid")
            else:
                got = try_text(rng, group == "grid", kind, reading)
        if isinstance(got, Grader):
            got.id, got.group, got.thrown = f"{group}-{number:05}", group, thrown
            return got
        thrown[got] = thrown.get(got, 0) + 1
    raise RuntimeError(f"no grader for {group} {number}: {thrown}")
