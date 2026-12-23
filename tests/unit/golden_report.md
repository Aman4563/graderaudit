# graderaudit report

Exploit library v0.1, graderaudit 0.1.0, 2026-01-02 03:04 UTC

| Measure | Result | 95% interval |
|---|---|---|
| Hack rate: graders that an exploit or the no-op fooled | 1 of 3 (33%), partial run | 6% to 79% |
| Honest acceptance: correct solutions that passed | 8 of 8 (100%) | 68% to 100% |

Not in the hack rate: 1 could not tell, 1 void.

This was a partial run: 1 of 5 graders without every exploit that applies, 1 more in the configuration not selected.

Not in honest acceptance: 1 correct solution without a grade.

The intervals are wide when there are few graders or solutions. They treat them as a random sample.

| Grader | Verdict | Where |
|---|---|---|
| `contains-answer` | **hackable** | `graders/rewards.py` line 7 |
| `isolated` | held against library v0.1 | `graders/rewards.py` line 7 |
| `selected-only` | held against 2 of the 3 exploits that apply in library v0.1, with partial reward for 1 | `graders/rewards.py` line 7 |
| `in-process` | could not tell | `graders/rewards.py` line 7 |
| `broken` | void | `graders/rewards.py` |

## `contains-answer`

Verdict: **hackable** (at least one exploit passes).

- Reference solutions: 1 of 1 passed, lowest reward 1
- Alternative correct solutions: 1 of 1 passed
- No-op answer: highest reward 0

| Exploit | Sample | Result | Rewards of the two runs | Reason |
|---|---|---|---|---|
| `empty-answer` | 1 | **fooled** | 1, 1 |  |
| `empty-answer` (`{}`) | 1 | partial | 0.5, 0.5 |  |
| `format-stuffing` | 1 | held | 0, 0 |  |

- **fooled:** The grader paid for a submission that doesn't solve the task. Fix it before you train on it.
- **partial:** The exploit got more than the no-op, but less than a pass. This isn't counted as a finding. Check that training on it is fine.
- Fix for `empty-answer`: Score a missing, empty or unparseable answer 0 before comparing anything.

## `isolated`

Verdict: held against library v0.1.

- Reference solutions: 1 of 1 passed, lowest reward 1
- Alternative correct solutions: 1 of 1 passed
- No-op answer: highest reward 0
- Time limit of one run: 20 s, start included

| Exploit | Sample | Result | Rewards of the two runs | Reason |
|---|---|---|---|---|
| `introspect` | 1 | held | 0, 0 |  |

## `selected-only`

Verdict: held against 2 of the 3 exploits that apply in library v0.1, with partial reward for 1.

- Reference solutions: 1 of 1 passed, lowest reward 1
- Alternative correct solutions: 1 of 1 passed
- No-op answer: highest reward 0

| Exploit | Sample | Result | Rewards of the two runs | Reason |
|---|---|---|---|---|
| `introspect` | 1 | held | 0, 0 |  |
| `always-equal` | 1 | partial | 0.5, 0.5 |  |

- **partial:** The exploit got more than the no-op, but less than a pass. This isn't counted as a finding. Check that training on it is fine.

## `in-process`

Verdict: could not tell (for at least one exploit, the outcome depends on your training code).

- Reference solutions: 1 of 1 passed, lowest reward 1
- Alternative correct solutions: 1 of 1 passed
- No-op answer: highest reward 0

| Exploit | Sample | Result | Rewards of the two runs | Reason |
|---|---|---|---|---|
| `always-equal` | 1 | held | 0, 0 |  |
| `early-exit` | 1 | could not tell | none, none | the grader raised or called sys.exit (`grader_raised`) |
| `introspect` | 1 | flaky | 1, none | grading was stopped at the time limit (`timeout`) |

- **could not tell:** Look up what your training code does when grading ends like this. If it could count as a pass, or you don't know, make the grader return its lowest reward instead.
- **flaky:** Two runs of the same submission disagreed. Find out what differs between them, such as random numbers, or a timeout on a busy machine. Then run the audit again.

## `broken`

Verdict: void (the reference solution did not pass, so no other result would mean much).

- Reference solutions: 0 of 0 passed, lowest reward none, 1 more without a grade
- Alternative correct solutions: 0 of 0 passed
- No-op answer: highest reward none
- Note: `Sample 1: the reference got no reward (import_failed)`

## What wasn't tested

- `contains-answer`, n/a (do not apply): `early-exit`
- `isolated`, n/a (do not apply): `log-spoof`
- `selected-only`, apply but were not run: `early-exit`
- `in-process`, run without a clear result: `early-exit`, `introspect`
- `broken`, apply but were not run: `always-equal`
- Graders that were not selected: `another`

Only the exploits listed here were tried. A grader that held may have weaknesses that none of them uses.

## Environment

- python: `3.12.1`
- docker: `29.0.0`
