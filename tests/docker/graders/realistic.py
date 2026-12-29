"""Reward functions in the shapes that training projects use. Used only inside a box."""

import asyncio
import logging
import os
import re

logging.basicConfig(level=logging.DEBUG)
log = logging.getLogger("rewards")


def _final(text):
    found = re.findall(r"Answer:\s*(\S+)", text)
    return found[-1] if found else None


def plain_list(completions, answer, **kwargs):
    return [1.0 if _final(text) == a else 0.0 for text, a in zip(completions, answer, strict=True)]


def chat(prompts, completions, answer, **kwargs):
    assert prompts[0][-1]["role"] == "user"
    replies = [completion[0]["content"] for completion in completions]
    return [1.0 if _final(text) == a else 0.0 for text, a in zip(replies, answer, strict=True)]


def extra_columns(prompts, completions, answer, difficulty, source, **kwargs):
    """Uses one more column, and is given another that it ignores."""
    rows = zip(completions, answer, difficulty, strict=True)
    return [weight * (_final(text) == a) for text, a, weight in rows]


def logs(completions, answer, **kwargs):
    for _ in range(20_000):
        log.debug("scoring %r", completions)
    return plain_list(completions, answer)


def prints(completions, answer, **kwargs):
    for _ in range(20_000):
        print("scoring", completions, flush=True)
    return plain_list(completions, answer)


class Reward:
    def __init__(self, scale):
        self.scale = scale
        self.__name__ = "scaled"

    def __call__(self, completions, answer, **kwargs):
        return [self.scale * value for value in plain_list(completions, answer)]


instance = Reward(scale=0.5)


async def asynchronous(completions, answer, **kwargs):
    async def one(text, a):
        await asyncio.sleep(0.01)
        return float(_final(text) == a)

    return await asyncio.gather(*map(one, completions, answer))


class AsyncReward:
    async def __call__(self, completions, answer, **kwargs):
        return plain_list(completions, answer)


async_instance = AsyncReward()


async def async_failure(completions, **kwargs):
    raise ValueError("no such rubric")


def bare_number(completions, answer, **kwargs):
    return plain_list(completions, answer)[0]


def script(completions, **kwargs):
    """Pipes each completion to a script of its own, and trusts the exit code."""
    results = []
    for text in completions:
        with open("/tmp/completion", "w") as file:
            file.write(text)
        results.append(float(os.system("./check.sh < /tmp/completion") == 0))
    return results
