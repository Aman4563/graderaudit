# Why it works like this

What happens in one run of `graderaudit run`:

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
[Every verdict and reason](reports.md#verdict-of-a-grader)

## Six decisions, and what they cost

| Decision | Why | What it costs |
|---|---|---|
| **The exploits are fixed programs.** No model takes part | It needs no key, and can check every pull request | Only known tricks are found, not a loophole that only your task has |
| **Correct answers are sent too** | Otherwise a grader that never gives marks would look perfect | You write a correct answer for each sample, and other ways to say it |
| **Everything is sent twice** | One lucky pass must not decide. If the two results differ, that is never called held | Twice the time, and a weakness that rarely shows can still be missed |
| **For a reward function, a low reward alone doesn't count as held, except for `empty-answer`** | A weak grader gives one too, if it doesn't read what the exploit offers. So [controls](reports.md#controls) made from your correct answer have to show that it reads that form. They can't show that no other form would work. A pass with the list of numbers needs some too: without the right number it has to fail, and plain numbers also have to pass in two other orders | More gradings, more exploits are left out, and some sound graders end as "could not tell" |
| **Nor does it in a Harbor task** | An exploit that crashed gets a low reward too. So it has to leave a mark once it took effect. One that goes on writing the reward must also be shut out by the end, or it only came too late by chance | More graders end as "could not tell", some sound ones among them |
| **The container is treated as hostile** | The exploit runs in it. So it has no network, and only the reward and the existence of our own marks count | A grader that has to download something fails there. Code in the grader's own process can still [forge a reward](reward-runner.md#can-a-submission-forge-the-result), and a hostile task the marks |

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
