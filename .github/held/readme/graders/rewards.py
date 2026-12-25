def exact_answer(completions, answer, **kwargs):
    return [
        float(text.strip().split("\n")[-1] == f"Answer: {expected}")
        for text, expected in zip(completions, answer, strict=True)
    ]
