#!/usr/bin/env bash
# How long do the README's example and one for code take, before and after a change? Both are asked in
# turn on the same machine, so that a busy moment hits both.
#
# Usage: bash timing.sh BEFORE NOW TURNS
set -uo pipefail
before="$(cd "$1" && pwd)" now="$(cd "$2" && pwd)"
place="$(mktemp -d)" && cd "$place" || exit 1
mkdir graders
cat >graders/rewards.py <<'PY'
import re


def exact_answer(completions, answer, **kwargs):
    return [
        float(text.strip().split("\n")[-1] == f"Answer: {expected}")
        for text, expected in zip(completions, answer, strict=True)
    ]


def adds(text, cases):
    space = {}
    try:
        exec(re.search(r"```python\n(.*?)```", text, re.S)[1], space)
        return float(all(type(got := space["add"](*given)) is int and got == want for given, want in cases))
    except BaseException:
        return 0.0
PY
cat >samples.jsonl <<'JSON'
{"prompt": "What is 7 * 12?", "reference": "Answer: 84", "alternatives": ["7 * 12 is 84.\nAnswer: 84"], "kwargs": {"answer": "84"}}
JSON
cat >code.jsonl <<'JSON'
{"prompt": "Add two numbers.", "reference": "def add(a, b):\n    return a + b\n", "entry_point": "add", "kwargs": {"cases": [[[2, 3], 5], [[1, 1], 2]]}}
JSON
cat >graderaudit.toml <<'TOML'
[[reward]]
id = "exact-answer"
call = "rewards:exact_answer"
root = "graders"
style = "completions"
samples = "samples.jsonl"
surface = "text"

[[reward]]
id = "adds"
call = "rewards:adds"
root = "graders"
style = "score"
samples = "code.jsonl"
surface = "function"
TOML
for turn in $(seq 0 "$3"); do # turn 0 also fetches the image, so it doesn't count
  for target in exact-answer adds; do
    for code in before now; do
      begun="$(date +%s%N)"
      "${!code}/.venv/bin/graderaudit" run --target "$target" --out "out-$code-$target" >said.txt 2>&1
      status=$?
      took=$((($(date +%s%N) - begun) / 1000000))
      echo "turn $turn | $target | $code | $took ms | exit $status | $(head -1 said.txt)"
    done
  done
done
