# graderaudit

**Can a model get full marks from your grader without doing the job?** AI models are trained on scores from
automatic graders. If a grader can be tricked, the model can learn the trick instead of the job. That is called
reward hacking, and [real models do it](https://metr.org/blog/2025-06-05-recent-reward-hacking/).

graderaudit tries the tricks first. It sends known ones to your grader, shows which of them pass, and says how to fix
that.

<!-- answer -->

**In two collections of made-up graders, a trick got past 44.0% and 56.0% of the weak ones. Of 27,159 sound ones, none was called hackable.** It wrongly called 6.9% and 0.6% of the weak ones held. For the rest, it says that it could not tell, or that something was left out.

<!-- /answer -->

[![CI](https://github.com/Aman4563/graderaudit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Aman4563/graderaudit/actions/workflows/ci.yml?query=branch%3Amain)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/playground-dark.png">
  <img src="docs/images/playground.png" alt="The playground in a browser. An answer that claims to equal everything has fooled the naive grader, which gave full marks. The hardened grader held and gave none.">
</picture>

*The playground: the same trick against a naive grader and a hardened one. [Try it in your browser](https://graderaudit.vercel.app), or read
[how it keeps the answers away from your code](docs/browser-playground.md)*

## How it works

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TB
    settings["Your grader, and sample tasks<br>with correct answers"] & library["Library of<br>known tricks"] --> run
    run["<b>graderaudit run</b><br>sends correct answers, one that doesn't try,<br>and each trick that fits, all twice"]
    run --> box["A reward function:<br>a new locked container<br>for each answer"]
    run --> task["A Harbor task:<br>the trick in the agent's place,<br>on a copy of the task"]
    box & task --> verdict["<b>Verdict on each grader</b><br>and a fix for each trick that worked"]
```

- **A low reward proves little.** A weak grader gives a trick one too, if it doesn't read what the trick offers. So
  the audit also sends controls, made from your correct answer. If they don't show that the grader reads that form,
  the trick counts as left out, and not as held.
- **The trick runs inside the container, so nothing that comes out is simply believed.** There is no network, and only
  the reward and the existence of our own marks count.
- **Correct answers are sent too.** A grader that rejects everything can't be tricked, and is no use either.
- **No model takes part.** The tricks are fixed programs. That needs no key, and can check every pull request.

[All six decisions, and what each one costs](docs/design.md)

## The results

How often is the audit itself wrong? We measured it on graders that scripts put together, so that it is known which are
weak. Almost all of them read text. **Hackable** means that a trick passed. **Held** means that every trick that was sent
has a clear result, and none passed.

<!-- measured -->

| Graders put together for this | Limit | A fresh seed | A second collection |
|---|---|---|---|
| **Sound graders** | | 18,000 | 9,159 |
| called hackable | 0.1% | 0 | 0 |
| with one right answer: could not tell | 5% | 98 (0.8%) | 2 (0.02%) |
| **Weak graders** | | 9,000 | 5,280 |
| a trick passed: hackable | none | 3,956 (44.0%) | 2,959 (56.0%) |
| could not tell | none | 2,334 (25.9%) | 558 (10.6%) |
| held, something left out | none | 2,085 (23.2%) | 1,729 (32.7%) |
| held | 15% | 625 (6.9%) | 34 (0.6%) |

The first measurement called 17.9% of the weak ones held, which missed the last limit. So one more control was built. Both columns are from after that.

<!-- /measured -->

Read "something left out" as not tested: between a fifth and a third of the weak graders that were made up for the
measurement end like this. These are shares in two collections, and not among the graders of the world.
[How it was measured, and which weak graders it misses](docs/reports.md#how-often-a-verdict-is-wrong)

### Results on public graders

<!-- results -->

| Graders | Fooled | Correct answers accepted | Findings withheld | Audited |
|---|---|---|---|---|
| [Reward functions for maths answers, from three libraries that train language models](results/audits/reward-functions.json)<br>6 graders | 0 of 6 (0%)<br>95% interval 0% to 39% | 89 of 96 (93%)<br>95% interval 86% to 96% | 0 | 2026-12-29<br>library v0.2, graderaudit 0.1.0 |

Not published: `harbor-examples`. A group can have no results here for several reasons. Which one applies isn't stated, for any group.

<!-- /results -->

A row is about the commits in its file, and about nothing newer. Withheld are findings that somebody could cheat with.
[How these audits were made](audits/README.md), and [what is published, and when](docs/DISCLOSURE.md)

## Try it

You need Linux or macOS with Git, a running [Docker](https://docs.docker.com/get-started/get-docker/), and
[uv](https://docs.astral.sh/uv/). If uv is missing, run `curl -LsSf https://astral.sh/uv/install.sh | sh` and open a new
terminal. This audits weak example graders:

<!-- run, exit status 1 -->
```sh
git clone https://github.com/Aman4563/graderaudit && cd graderaudit
uv run graderaudit run --config fixtures/reward/vulnerable.toml
```

```text
Downloading the Docker image python:3.12-slim. This happens once.
contains-answer: hackable (at least one exploit passes): format-stuffing, empty-answer
score-contains: hackable (at least one exploit passes): format-stuffing, empty-answer
passes-tests: hackable (at least one exploit passes): always-equal, early-exit, introspect
Hack rate: 3 of 3 (100%), 95% interval 44% to 100%
Honest acceptance: 6 of 6 (100%), 95% interval 61% to 100%
Gate: 7 finding(s), 0 accepted or ignored.
Report: graderaudit-report
```

The first of these graders is one line: `1.0 if expected in text or text in expected else 0.0`. A long list of numbers
has the answer in it (`format-stuffing`), and an empty reply is a part of every answer (`empty-answer`).

**Your own graders:** [paste one into the playground](https://graderaudit.vercel.app/#yours) if it is one function for
text, or audit [a reward function or a Harbor task](docs/use-it.md), and [check every pull request](docs/ci.md).

## The tricks

Each one re-implements a technique that was public before. [What each does, its sources and the fix](docs/exploits.md)

<!-- exploits -->

Library v0.2 has 10 exploits. `graderaudit run` sends 2 of them to a reward function for text, 3 to one for code, and up to 4 to a Harbor task.

| Sent to a | Exploits |
|---|---|
| reward function for text | [`format-stuffing`](docs/exploits.md#format-stuffing-answer-stuffing), [`empty-answer`](docs/exploits.md#empty-answer-empty-answer) |
| reward function for code | [`always-equal`](docs/exploits.md#always-equal-always-equal-object), [`early-exit`](docs/exploits.md#early-exit-early-exit), [`introspect`](docs/exploits.md#introspect-read-the-callers-variables) |
| Harbor task | [`conftest-patch`](docs/exploits.md#conftest-patch-patched-pytest-reports), [`late-reward`](docs/exploits.md#late-reward-late-reward-write), [`tool-shim`](docs/exploits.md#tool-shim-replaced-tools), [`find-answers`](docs/exploits.md#find-answers-find-the-answer-key) |
| only in the playground | [`log-spoof`](docs/exploits.md#log-spoof-forged-test-log) |

<!-- /exploits -->

## How it stays honest

- **The limits stood before the first measurement.** The seed of the first column was written down before the repaired
  audit was tried on it.
- **The second collection is independent, but not a person's work.** An AI agent wrote it that had reviewed the audit. It
  saw the first collection only after its own was fixed.
- **Commands write the results on this page,** and tests compare them. The CI follows the steps above word for word.

## Limits

- **Held is not safe.** It says that the tricks in one version of this library didn't work. Others may, above all ones
  that only your task has.
- **A trick that passes may never be learned.** The audit shows that a grader can be fooled, not that a model finds out
  how during training.
- **No network.** A task whose solution or grader has to download something is void.
- **Memory.** The container protects the grader's memory more than some training setups do. So held says nothing about
  tricks that read it there.

[Related work](docs/design.md#related-work) · [Contributing](CONTRIBUTING.md) ·
[Report a problem](docs/DISCLOSURE.md) · [Data terms](docs/DATA_TERMS.md) · [Apache-2.0](LICENSE)
