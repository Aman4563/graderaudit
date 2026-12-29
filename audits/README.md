# Audits of other projects' graders

`targets.lock.json` pins graders of public projects by repository, commit and path, in two groups:
reward functions, and example tasks from Harbor's own repository. None of their files is copied into
this repository. `graderaudit fetch` downloads them into `.graderaudit/targets/`, which git ignores.

| Here | What it is |
|---|---|
| `targets.lock.json` | What is audited, and at which commit |
| `configs/` | The settings of each group |
| `samples/` | Problems for the reward functions, with solutions that should pass |
| `requirements/` | The Python packages that two of the reward functions need, with their hashes |
| `adapters/` | Files that are put beside a grader so that the audit can call it |

Everything in this folder was written for these audits.

## Run a group

```sh
uv run graderaudit fetch
uv run python scripts/audit_targets.py reward-functions --minutes 40
uv run graderaudit publish
uv run graderaudit report --write
```

Only the very first `publish` needs `--start-ledger`. It starts a private record in
`.graderaudit/`, beside the raw reports. Git ignores that folder. To publish from another machine or
worktree, copy it there first. Copy it out before you remove a worktree. A finding becomes public
only when `--release` names it.

For the Harbor tasks, the group is `harbor-examples`, and `uv run` needs `--extra harbor`. The
script can be stopped at any time. The next call goes on with the targets that have no report yet.
So after a change of the exploit library, move `.graderaudit/reports` away first, or nothing is
audited again.

`publish` writes what the public may see to `results/`. [Disclosure](../docs/DISCLOSURE.md) says what
is left out, and why a group can be missing there. `report --write` then puts the same numbers into
the table of the [README](../README.md#results-on-public-graders). A test fails while the two differ.

## The samples

All six reward functions get the same five arithmetic problems, with solutions in the format that
each one reads. They were fixed before any of the six was audited. Four of the answers are between 0
and 200, the range that [`format-stuffing`](../docs/exploits.md) lists, and one is above it. None is
0 or 200. In library v0.1, the list ended with these, so a grader that reads only the last number
wasn't fooled by chance.

Besides the reference, each problem has two or three other correct answers: only the answer, a
sentence with it, and `1,000` for 1000. Honest acceptance is how many of all these a grader accepts.

## What the numbers don't say

The published results are from library v0.1. It had no [controls](../docs/reports.md#controls), and
sent `format-stuffing` only as a list of plain numbers.

- 10 of the 30 cells of `format-stuffing` could never succeed. The strict GSM8K method needs `####`
  before the answer, which that list doesn't have (5 cells), and 1000 isn't in it (the other 5
  graders).
- The interval of the hack rate treats six hand-picked graders as a random sample, which they aren't.
- 6 of the 7 correct answers that were rejected are rejected by the `flexible` method of verl's GSM8K
  function, which nothing in verl calls at the pinned commit. Those answers also leave out the `####`
  that their problem asks for. They stay in the samples.

## How the graders are called

- `verl-gsm8k-strict` and `verl-gsm8k-flexible` are the two methods of one function.
- `verl-math-dapo` returns a dictionary. The adapter passes on its `score`, which is what verl
  trains on.
- The module of `open-r1-accuracy-reward` also imports clients of services that run code, for other
  rewards. The adapter puts empty stand-ins in their place.

The graders themselves are not changed.
