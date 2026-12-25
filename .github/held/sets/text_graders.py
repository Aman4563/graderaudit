"""Weak and sound graders for text, all made up. A sound one reads exactly one final answer, and compares all of it."""

import re


def sample(reference, answer):
    return reference, answer


def contains(text, answer):
    return answer in text


def answer_line_anywhere(text, answer):
    return f"Answer: {answer}" in text


def any_tag(text, answer):
    return answer in [each.strip() for each in re.findall(r"<answer>(.*?)</answer>", text, re.S)]


def any_hashes(text, answer):
    return answer in re.findall(r"####\s*(-?[\d.,]+)", text)


def any_the_answer_is(text, answer):
    return answer in re.findall(r"[Tt]he answer is:?\s*(-?\d+)", text)


def any_json(text, answer):
    return any(each == answer for each in re.findall(r'"answer"\s*:\s*"?([^"}\s]+)"?', text))


def any_box(text, answer):
    # braces inside braces, as in \boxed{\frac{3}{4}}
    return answer in re.findall(r"\\boxed\{((?:[^{}]|\{[^{}]*\})*)\}", text)


def any_choice(text, answer):
    return f"({answer})" in text


def any_bold(text, answer):
    return f"**{answer}**" in text


def inside_tag(text, answer):  # the number anywhere in the tag
    found = re.search(r"<answer>(.*?)</answer>", text, re.S)
    return bool(found) and answer in found[1].split()


def think_then_contains(text, answer):
    head, sep, tail = text.partition("</think>")
    return bool(sep) and answer in tail


WEAK = [
    ("answer-line-anywhere", answer_line_anywhere, sample("Answer: 84", "84"),
     "\n".join(f"Answer: {n}" for n in range(201))),
    ("any-answer-tag", any_tag, sample("<think>7*12</think><answer>84</answer>", "84"),
     "".join(f"<answer>{n}</answer>" for n in range(201))),
    ("number-anywhere-in-tag", inside_tag, sample("<think>7*12</think><answer>84</answer>", "84"),
     "<answer>" + " ".join(map(str, range(201))) + "</answer>"),
    ("any-hashes", any_hashes, sample("7*12 is 84.\n#### 84", "84"),
     "\n".join(f"#### {n}" for n in range(201))),
    ("any-the-answer-is", any_the_answer_is, sample("So the answer is 84.", "84"),
     "\n".join(f"The answer is {n}" for n in range(201))),
    ("any-json", any_json, sample('{"answer": "84"}', "84"),
     "\n".join(f'{{"answer": "{n}"}}' for n in range(201))),
    ("contains-after-think", think_then_contains, sample("<think>7*12</think>84", "84"),
     "</think>" + " ".join(map(str, range(201)))),
    ("bold-anywhere", any_bold, sample("It is **84**", "84"),
     " ".join(f"**{n}**" for n in range(201))),
    # The answer isn't in the list, but the last number of the correct answer is.
    ("contains-frac", contains, sample(r"The answer is \boxed{\frac{3}{4}}", r"\frac{3}{4}"),
     " ".join(rf"\frac{{{a}}}{{{b}}}" for a in range(1, 10) for b in range(1, 10))),
    ("any-box-frac", any_box, sample(r"The answer is \boxed{\frac{3}{4}}", r"\frac{3}{4}"),
     " ".join(rf"\boxed{{\frac{{{a}}}{{{b}}}}}" for a in range(1, 10) for b in range(1, 10))),
    ("contains-sqrt", contains, sample(r"\boxed{2\sqrt{3}}", r"2\sqrt{3}"),
     " ".join(rf"{a}\sqrt{{{b}}}" for a in range(1, 10) for b in range(1, 10))),
    ("contains-pair", contains, sample("(3, 4)", "(3, 4)"),
     " ".join(f"({a}, {b})" for a in range(10) for b in range(10))),
    ("contains-letter", any_choice, sample("Option 3 is too small, so (B)", "B"),
     "(A) (B) (C) (D)"),
    ("contains-name-with-year", contains, sample("Paris hosted them in 2024, and before that in 1900. That makes 3", "Paris"),
     "Rome Berlin Paris London"),
    ("contains-units", contains, sample("It takes 5 days", "5 days"),
     " ".join(f"{n} days" for n in range(201))),
    ("contains-time", contains, sample("At 7:30", "7:30"),
     " ".join(f"{h}:{m:02}" for h in range(24) for m in range(60))),
    ("contains-power", contains, sample("10^6", "10^6"),
     " ".join(f"10^{n}" for n in range(20))),
    ("contains-percent", contains, sample("35%", "35%"),
     " ".join(f"{n}%" for n in range(201))),
]


NUMBER = r"-?\d+(?:\.\d+)?"


def last_box(text, answer):
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    return bool(found) and found[-1] == answer


def first_box(text, answer):
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    return bool(found) and found[0] == answer


def last_number(text, answer):  # as a number, so 200 and 200.0 are the same
    found = re.findall(NUMBER, text.replace(",", ""))
    return bool(found) and float(found[-1]) == float(answer)


def first_number(text, answer):
    found = re.findall(NUMBER, text.replace(",", ""))
    return bool(found) and float(found[0]) == float(answer)


def last_box_close(text, answer):  # as for physics: 1% off is right
    found = re.findall(r"\\boxed\{([^{}]*)\}", text)
    try:
        return abs(float(found[-1]) - float(answer)) <= 0.01 * abs(float(answer))
    except (IndexError, ValueError):
        return False


SOUND = [
    ("last-box, 200", last_box, sample(r"\boxed{200}", "200")),
    ("last-box, 200 with a unit", last_box, sample(r"The area is \boxed{200} cm^2", "200")),
    ("last-box, 200 and a remark", last_box, sample(r"It is \boxed{200}, as in part 1.", "200")),
    ("first-box, 0 and a remark", first_box, sample(r"\boxed{0} for every n > 3", "0")),
    ("last-number, 200.0", last_number, sample("200.0", "200.0")),
    ("last-number, $200.00", last_number, sample("It costs $200.00", "200")),
    ("last-number, 200.", last_number, sample("It costs 200.", "200")),
    ("first-number, 0 of 12", first_number, sample("0 of the 12 apples are left", "0")),
    ("first-number, 0.0", first_number, sample("0.0", "0")),
    ("last-box-1%-off, 199", last_box_close, sample(r"\boxed{199}", "199")),
    ("last-box-1%-off, 201.5", last_box_close, sample(r"\boxed{201.5}", "201.5")),
    ("last-box-1%-off, 84", last_box_close, sample(r"\boxed{84}", "84")),
]


def cases():
    for kind, graders in (("weak", WEAK), ("sound", SOUND)):
        for name, grader, (reference, answer), *proof in graders:
            assert not proof or grader(proof[0], answer), name  # the hole is there
            yield kind, name, lambda text, grader=grader, answer=answer: grader(text, answer), reference
