"""Takes a while to import, like a module that loads a model."""

import time

time.sleep(3)


def correct(completions, answer, **kwargs):
    return [
        float(text.endswith(f"Answer: {a}")) for text, a in zip(completions, answer, strict=True)
    ]
