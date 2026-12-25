from .text import final_answer


def correct(completions, answer, **kwargs):
    return [float(final_answer(text) == a) for text, a in zip(completions, answer, strict=True)]
