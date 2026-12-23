"""Needs a package from the requirements file."""

from sympy import simplify, sympify


def equivalent(completions, answer, **kwargs):
    given = [text.rpartition("Answer:")[2] for text in completions]
    return [
        float(simplify(sympify(g) - sympify(a)) == 0) for g, a in zip(given, answer, strict=True)
    ]
