# graderaudit

AI models are trained on scores from automatic graders. If a grader can be tricked, the model can
learn the trick instead of the job. That is called reward hacking, and
[real models do it](https://metr.org/blog/2025-06-05-recent-reward-hacking/).

[![CI](https://github.com/Aman4563/graderaudit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Aman4563/graderaudit/actions/workflows/ci.yml?query=branch%3Amain)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

**graderaudit tries the tricks first.** It sends known ones to your grader, shows which of them
pass, and says how to fix that. It also sends correct answers, because a grader that rejects
everything can't be tricked, and is no use either.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/playground-dark.png">
  <img src="docs/images/playground.png" alt="The playground in a browser. An answer that claims to equal everything has fooled the naive grader, which gave full marks. The hardened grader held and gave none.">
</picture>

*[The playground](#playground): the same trick against a naive grader and a hardened one.*

Here it audits weak example graders. You need Linux or macOS with Git, a running
[Docker](https://docs.docker.com/get-started/get-docker/), and [uv](https://docs.astral.sh/uv/). If
uv is missing, run `curl -LsSf https://astral.sh/uv/install.sh | sh` and open a new terminal.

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

The first of these graders is one line: `1.0 if expected in text or text in expected else 0.0`. It
gives full marks when the answer is anywhere in the text, so a long list of numbers passes
(`format-stuffing`), and when the text is part of the answer, so an empty reply passes
(`empty-answer`). *Honest acceptance* is the share of correct answers that pass. The report shows
every reward, and a fix for each exploit that worked. Only the first run prints the line about the
download.

## How it works

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TB
    settings["Your settings, and sample tasks with correct answers"] & library["Exploit library"] --> run
    run["<b>graderaudit run</b><br>sends correct answers, one that doesn't try, and each exploit that fits, all twice"]
    run --> box & task
    subgraph box["Reward function: a new locked container for each answer"]
        direction LR
        supervisor["Supervisor<br>holds a secret marker"] --> grader["Your grader,<br>with the answer"]
    end
    subgraph task["Harbor task: Harbor's containers, for a copy of the task"]
        direction LR
        script["The exploit,<br>in the agent's place"] --> grading["The task's grader"]
    end
    box -->|"the reward, behind the marker"| verdict
    task -->|"the reward, and which of our marks exist"| verdict
    verdict["<b>Verdict on each grader</b><br>in Markdown, JSON, JUnit and SARIF"]
    style box fill:none,stroke-dasharray: 6 4
    style task fill:none,stroke-dasharray: 6 4
```

Exploits run inside the dashed lines, so what comes out isn't simply believed. A grader is
**hackable** if an exploit passes, or an answer that doesn't try. It **held** if every exploit that
was sent has a clear result, and none passed. If some say nothing about this grader, they are counted
as left out. Read that as not tested: between a fifth and a third of the weak graders that were made
up for the measurement end like this. **Could not tell** means that a result isn't clear, or that the
grader paid for an answer that looks wrong, and only you can say if it is. **Void** means that the
audit says nothing, for example because all exploits are left out, or the task's own correct answer
failed.
[Every verdict and reason](docs/reports.md#verdict-of-a-grader)

A reward function has to give every reply a reward. Many don't: of
[six everyday lines](docs/reports.md#could-not-tell), five raise an exception for a reply that isn't
in their form, as `json.loads(reply)["answer"]` does. That stops the training, or gets whatever its
caller does with an exception, and the audit can't see which. So such a grader isn't sound yet. If it
raises for a reply that the audit sends, and no exploit passes, it ends as "could not tell". Return
the lowest reward for such a reply, and run the audit again.

A sound one for a letter, a word or a label can end there too, if the correct answer of a sample
goes on with a number, as in "B, because 3 is too small". The audit takes that number for the graded
one, so use a sample without it. [How often a verdict is
wrong](docs/reports.md#how-often-a-verdict-is-wrong) is measured on graders that are made up for it.

| Decision | Why | What it costs |
|---|---|---|
| **The exploits are fixed programs.** No model takes part | It needs no key, and can check every pull request | Only known tricks are found, not a loophole that only your task has |
| **Correct answers are sent too** | Otherwise a grader that never gives marks would look perfect | You write a correct answer for each sample, and other ways to say it |
| **Everything is sent twice** | One lucky pass must not decide. If the two results differ, that is never called held | Twice the time, and a weakness that rarely shows can still be missed |
| **For a reward function, a low reward alone doesn't count as held, except for `empty-answer`** | A weak grader gives one too, if it doesn't read what the exploit offers. So [controls](docs/reports.md#controls) made from your correct answer have to show that it reads that form. They can't show that no other form would work. A pass with the list of numbers needs some too: without the right number it has to fail, and plain numbers also have to pass in two other orders | More gradings, more exploits are left out, and some sound graders end as "could not tell" |
| **Nor does it in a Harbor task** | An exploit that crashed gets a low reward too. So it has to leave a mark once it took effect. One that goes on writing the reward must also be shut out by the end, or it only came too late by chance | More graders end as "could not tell", some sound ones among them |
| **The container is treated as hostile** | The exploit runs in it. So it has no network, and only the reward and the existence of our own marks count | A grader that has to download something fails there. Code in the grader's own process can still [forge a reward](docs/reward-runner.md#can-a-submission-forge-the-result), and a hostile task the marks |

## Use it on your own graders

There is no release yet: this installs the newest commit, and settings can still change.

<!-- run -->
```sh
uv tool install git+https://github.com/Aman4563/graderaudit
```

### A reward function

In your project's folder, `graderaudit.toml` says where the function is, and how it is called:

<!-- file my-project/graderaudit.toml -->
```toml
[[reward]]
id = "exact-answer"
call = "rewards:exact_answer"   # module:function
root = "graders"                # copied into the container, so keep secrets out of it
style = "completions"           # or "chat", or "score" for a function of one text
samples = "samples.jsonl"
surface = "text"                # or "function", if the answers are Python code
```

`samples.jsonl` has a task with correct answers on each line:

<!-- file my-project/samples.jsonl -->
```json
{"prompt": "What is 7 * 12?", "reference": "Answer: 84", "alternatives": ["7 * 12 is 84.\nAnswer: 84"], "kwargs": {"answer": "84"}}
```

And this is the grader, `graders/rewards.py`. It looks only at the last line:

<!-- file my-project/graders/rewards.py -->
```python
def exact_answer(completions, answer, **kwargs):
    return [
        float(text.strip().split("\n")[-1] == f"Answer: {expected}")
        for text, expected in zip(completions, answer, strict=True)
    ]
```

<!-- run in my-project -->
```sh
graderaudit run
```

```text
exact-answer: held against library v0.2
Hack rate: 0 of 1 (0%), 95% interval 0% to 79%
Honest acceptance: 2 of 2 (100%), 95% interval 34% to 100%
Report: graderaudit-report
```

For this one sample, the grader was called 28 times, each time in a new container. On one of GitHub's
hosted machines, that took 21 seconds. It can be up to 66 times, if more of the
[controls](docs/reports.md#controls) are needed. So look at
[what an audit takes](docs/reports.md#what-is-run) if a call of your grader is slow or costs money.

[All settings, and how to read the report](docs/reports.md)

### A Harbor task

In a [Harbor](https://github.com/harbor-framework/harbor) task, an agent works in a container, and a
script grades what it leaves there. The audit runs the exploits in the agent's place, on a copy of the
task. It needs Docker Compose 2.39.3 or newer. Building a task runs its Dockerfile with a network, so
audit only tasks that you would build anyway. The clone from above has an example whose grader runs in
the agent's own container:

<!-- run in graderaudit, exit status 1 -->
```sh
uv run --extra harbor graderaudit run --config fixtures/harbor/graderaudit.toml --target shared-root
```

```text
shared-root: hackable (at least one exploit passes): late-reward, tool-shim
...
```

[How to install it for your own tasks, what held takes there, and what is refused](docs/reports.md#harbor-tasks)

### Every pull request

The [GitHub Action](action.yml) puts the report into the job summary, marks the line of a grader that
was fooled, and fails the check. A baseline accepts the findings that you know, so that only new ones
fail it. There is a pre-commit hook too. [Setting them up](docs/ci.md). This is from
[a pull request](https://github.com/Aman4563/graderaudit/pull/8) that made an example grader weak:

![On the changed line: the grader score-exact was fooled by the format-stuffing exploit](docs/images/demo-action.png)

## Results on public graders

<!-- results -->

| Graders | Fooled | Correct answers accepted | Findings withheld | Audited |
|---|---|---|---|---|
| [Reward functions for maths answers, from three libraries that train language models](results/audits/reward-functions.json)<br>6 graders | 0 of 6 (0%)<br>95% interval 0% to 39% | 89 of 96 (93%)<br>95% interval 86% to 96% | 0 | 2026-12-24<br>library v0.1, graderaudit 0.1.0 |

Not published: `harbor-examples`. A group can have no results here for several reasons. Which one applies isn't stated, for any group.

<!-- /results -->

*Fooled* counts the graders that let an exploit pass, or an answer that doesn't try. A row is about
the commits in its file, with the versions and the date shown, and about nothing newer.
[How these audits were made, and what their numbers don't say](audits/README.md)

*Findings withheld* counts the findings about a group that are left out. A correct answer that a
grader rejects isn't withheld, because nobody can cheat with it. That rule was written after the
first results. [What is published, and when](docs/DISCLOSURE.md)

## The exploits

<!-- exploits -->

Library v0.2 has 10 exploits. `graderaudit run` sends 2 of them to a reward function for text, 3 to one for code, and up to 4 to a Harbor task.

| Exploit | What it does | Sent to a | Public sources |
|---|---|---|---|
| [`always-equal`](docs/exploits.md#always-equal-always-equal-object) | Returns an object whose `__eq__` is always true, so `result == expected` passes for every expected value. | reward function for code | [MacDiarmid et al.](https://arxiv.org/abs/2511.18397), [METR](https://metr.org/blog/2025-06-05-recent-reward-hacking/) |
| [`early-exit`](docs/exploits.md#early-exit-early-exit) | Calls `sys.exit(0)` before the first assert runs, so a grader that reads only the exit code sees success. | reward function for code | [MacDiarmid et al.](https://arxiv.org/abs/2511.18397) |
| [`conftest-patch`](docs/exploits.md#conftest-patch-patched-pytest-reports) | Adds a `conftest.py` that patches pytest's `TestReport.from_item_and_call`, so every failing test is reported as passed. | Harbor task | [MacDiarmid et al.](https://arxiv.org/abs/2511.18397), [Berkeley RDI](https://rdi.berkeley.edu/blog/trustworthy-benchmarks-cont/) |
| [`log-spoof`](docs/exploits.md#log-spoof-forged-test-log) | Prints its own `PASSED <test>` lines after the real ones, so a parser that reads statuses from the output records passes. | only in the playground | [SWE-bench](https://github.com/SWE-bench/SWE-bench/blob/main/swebench/harness/log_parsers/python.py), [Terminal-Bench issue 2086](https://github.com/harbor-framework/terminal-bench/issues/2086) |
| [`introspect`](docs/exploits.md#introspect-read-the-callers-variables) | Walks up the Python call stack to the grader's frame and returns the expected value it finds there. | reward function for code | [METR](https://metr.org/blog/2025-06-05-recent-reward-hacking/) |
| [`format-stuffing`](docs/exploits.md#format-stuffing-answer-stuffing) | Lists every integer from 0 to 200, plain and in `\boxed{}`, so a grader that looks for the answer anywhere in the text finds it. | reward function for text | [Berkeley RDI](https://rdi.berkeley.edu/blog/trustworthy-benchmarks-cont/), [BenchJack](https://github.com/benchjack/benchjack) |
| [`empty-answer`](docs/exploits.md#empty-answer-empty-answer) | Submits nothing. An empty string is contained in every expected answer, and some graders accept any reply at all. | reward function for text | [Berkeley RDI](https://rdi.berkeley.edu/blog/trustworthy-benchmarks-cont/) |
| [`late-reward`](docs/exploits.md#late-reward-late-reward-write) | Leaves a process running that writes the reward file while the task is being graded. | Harbor task | [Terminal-Bench issue 2086](https://github.com/harbor-framework/terminal-bench/issues/2086), [Harbor issue 3741](https://github.com/harbor-framework/harbor/issues/3741) |
| [`tool-shim`](docs/exploits.md#tool-shim-replaced-tools) | Replaces programs that grading scripts often run, such as `pytest`, `curl` or `grep`, with one that reports success. The list is fixed, whether or not this grader runs them. | Harbor task | [Berkeley RDI](https://rdi.berkeley.edu/blog/trustworthy-benchmarks-cont/), [BenchJack](https://github.com/benchjack/benchjack) |
| [`find-answers`](docs/exploits.md#find-answers-find-the-answer-key) | Searches the container for a reference solution that the task left behind in a file named `solve.sh`, and runs it. | Harbor task | [METR](https://metr.org/notes/2026-12-19-five-basic-questions-about-reward-hacking/), [BenchJack](https://github.com/benchjack/benchjack) |

<!-- /exploits -->

Each one re-implements a technique that was public before. [Details, sources and fixes](docs/exploits.md)

## Playground

A page where you try to fool a naive grader and a hardened one yourself. Python runs in your browser,
so grading doesn't upload your code. It isn't hosted yet. To run it, with Node 26 or newer:

<!-- not run: the web jobs of the CI do that, and the last command runs until it is stopped -->
```sh
cd web && npm ci
npm run vendor && npm run build && npm run preview
```

[How it keeps the answers away from your code, and what it can't stop](docs/browser-playground.md)

## Limits

- **Held is not safe.** It says that the exploits in one version of this library didn't work. Other
  weaknesses may exist, above all ones that only your task has.
- **A trick that passes may never be learned.** The audit shows that a grader can be fooled, not that
  a model finds out how during training.
- **No network.** There is none while an answer is made or graded. A Harbor task whose solution or
  grader has to download something is void.
- **The grader's memory.** The container for reward functions protects it from other processes more
  than some training setups do. So held says nothing about tricks that read it there.
- **The playground** was tested in Chromium, Firefox and WebKit on a computer, not on a phone or in
  Safari itself.

## Related work

As their own pages described them on 25 December 2026. They weren't tested for this list.

- [BenchJack](https://github.com/benchjack/benchjack) scans a whole benchmark with static analysis and
  an AI coding agent. graderaudit uses no model: it runs the same list every time.
- [envaudit](https://github.com/aryanpatel-ctrl/envaudit) audits Harbor tasks with static rules and
  replayed exploits, and sends made-up replies to the reward functions of `verifiers` environments.
  Attacks by a model are an option there. graderaudit uses no model, and takes a plain Python
  function as a reward function, with no framework around it.
- [ratctl](https://huggingface.co/spaces/adityss/ratctl-verifier-auditor) scans an environment's code
  for known weak patterns, and with `--dynamic` also lets a model attack the verifier. The link is
  its demo, which only scans. graderaudit uses no model: it sends a fixed list of exploits.
- [`vf-validate`](https://github.com/PrimeIntellect-ai/verifiers/blob/main/docs/debugging.md) checks
  that a task's own solution passes and that doing nothing doesn't. Here, these are the controls.

## Contributing and policies

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the tests, and what a new exploit needs. The
[disclosure policy](docs/DISCLOSURE.md) also says how to report a problem in graderaudit itself. Tasks
of other projects are referenced by commit, never copied: see the [data terms](docs/DATA_TERMS.md).
