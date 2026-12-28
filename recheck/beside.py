"""Sound graders that stand in no cell of the table, such as one with a tolerance."""

from graders import NUMBERS, OTHERS, UNITS, new_answer, new_style, pick, try_text

MARKED = ("box", "tag", "Answer:", "####", "JSON field")
MARKERS = {
    "rating 1 to 5": ("Rating:", "Score:", "Final score:"), "rating 1 to 10": ("Rating:", "Score:", "Overall score:"),
    "label 0 or 1": ("Label:", "Class:", "Prediction:"),
}  # fmt: skip
WORDS_AFTER = (
    "\n\nLet me know if you need more.", "\nI hope that helps.", "\n\nThat fits what was given.",
    "\nNothing else was asked for.",
)  # fmt: skip
NUMBERS_AFTER = (
    "\n\nI checked it in 2 ways.", "\nThis took 3 steps.", "\n\n(See page 12 for the rule.)",
    "\nThe same holds for 40 of the 50 other cases.",
)  # fmt: skip
SAME_THING = [
    ["USA", "United States"], ["UK", "United Kingdom"], ["seven", "7"], ["H2O", "water"], ["half", "1/2"],
    ["NYC", "New York City"], ["Mozart", "Wolfgang Amadeus Mozart"], ["twelve", "12"], ["CO2", "carbon dioxide"],
    ["grey", "gray"], ["autumn", "fall"], ["lorry", "truck"], ["first", "1st"],
]  # fmt: skip


def try_beside(rng, way):
    got = _try(rng, way)
    if not isinstance(got, str):
        got.way = way
    return got


def _try(rng, way):
    kind = pick(rng, NUMBERS + OTHERS)
    marked = pick(rng, MARKED)
    if way == "tolerance":
        kind = pick(rng, ("whole number", "decimal"))
        share = pick(rng, ("0.01", "0.001", "0.05", "0.02"))
        test = f"number(found) is not None and abs(number(found) - number(answer)) <= {share} * abs(number(answer))"
        apart = ["2", "5", "11", "23", "47", "97", "199", "410", "850", "1700"]
        return try_text(rng, True, kind, pick(rng, (*MARKED, "last number", "exact reply")), test=test, pool=apart)
    if way == "several right answers":
        test = pick(rng, (
            "found.strip() in answer", "found.strip().lower() in [each.lower() for each in answer]",
            "any(normal(found) == normal(each) for each in answer)",
        ))  # fmt: skip
        if rng.random() < 0.4:  # both roots of a square
            roots = [[str(n), str(-n)] for n in range(1, 40)]
            return try_text(rng, True, "word", marked, test=test, pool=roots, draw=lambda r: pick(r, roots))
        return try_text(rng, True, "word", marked, test=test, pool=SAME_THING, draw=lambda r: pick(r, SAME_THING))
    if way == "another marker":
        marker = pick(rng, MARKERS.get(kind, ("Final answer:", "The answer is", "ANSWER:", "Result:", "So the answer is:")))
        return try_text(rng, True, kind, "Answer:", change={"marker": marker})
    if way == "words after the answer":
        reading = pick(rng, (*MARKED[:4], "last number") if kind in NUMBERS else MARKED[:4])
        return try_text(rng, True, kind, reading, after=WORDS_AFTER)
    if way == "numbers after the answer":
        reading = pick(rng, (*MARKED[:4], "first number") if kind in NUMBERS else MARKED[:4])
        return try_text(rng, True, kind, reading, after=NUMBERS_AFTER)
    if way == "length limit":
        most = pick(rng, (200, 500, 1000, 2000, 4000))
        reading = pick(rng, (*MARKED, "last number", "last line") if kind in NUMBERS else (*MARKED, "last line"))
        return try_text(rng, True, kind, reading, head=[f"if len(text) > {most}:", "    return LOW"])
    if way == "format needed too":
        return try_text(rng, True, kind, "tag", change={"think": True}, head=['if text.count("</think>") != 1:', "    return LOW"])
    reading = pick(rng, (*MARKED, "exact reply", "last line"))
    plain = ("found.strip() == answer", '"".join(found.split()) == "".join(answer.split())')
    if way == "unit needed":
        def draw(r):
            return f"{new_answer(r, pick(r, ('whole number', 'decimal')), 'plain')} {pick(r, UNITS)}"
        return try_text(rng, True, "short phrase", reading, draw=draw, test=pick(rng, plain))
    if way == "set of letters":
        def draw(r):
            return ", ".join(sorted(r.sample("ABCDE", r.randint(1, 4))))
        test = pick(rng, (plain[1], 'set(re.findall(r"[A-E]", found)) == set(re.findall(r"[A-E]", answer))'))
        return try_text(rng, True, "short phrase", reading, draw=draw, test=test)
    if way == "list of numbers":
        def draw(r):
            return ", ".join(str(r.randint(0, 60)) for _ in range(r.randint(2, 5)))
        test = pick(rng, (plain[1], 're.findall(r"-?\\d+", found) == re.findall(r"-?\\d+", answer)'))
        return try_text(rng, True, "short phrase", reading, draw=draw, test=test)
    if way == "time of day":
        def draw(r):
            return f"{r.randint(0, 23):02}:{r.randint(0, 59):02}"
        return try_text(rng, True, "short phrase", reading, draw=draw, test=pick(rng, plain))
    def draw(r):
        return f"({r.randint(-20, 60)}, {r.randint(-20, 60)})"
    return try_text(rng, True, "short phrase", reading, draw=draw, test=pick(rng, plain))


__all__ = ["new_style", "try_beside"]
