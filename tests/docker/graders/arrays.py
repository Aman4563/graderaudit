import numpy as np


def array(completions, answer, **kwargs):
    right = [text.endswith(f"Answer: {a}") for text, a in zip(completions, answer, strict=True)]
    return np.asarray(right, dtype=np.float32)


def bare(completions, **kwargs):
    return np.asarray(1.0)
