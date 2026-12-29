# Audit your own graders

The [first page](../README.md#try-it) runs an audit of weak example graders. This one does it with yours. You need the
same: Linux or macOS with Git, a running Docker, and uv.

Is your grader one function for text, without other packages? Then
[the playground](https://graderaudit.vercel.app/#yours) tests it in your browser, with nothing to install.

This installs the newest commit. For the released version, put `@v0.2.0` behind the address. Until version 1.0,
settings can still change.

<!-- run -->
```sh
uv tool install git+https://github.com/Aman4563/graderaudit
```

## A reward function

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
  May be too strict. Right answers not accepted with: a full stop behind it, the answer in bold, the answer between dollar signs
Hack rate: 0 of 1 (0%), 95% interval 0% to 79%
Honest acceptance: 2 of 2 (100%), 95% interval 34% to 100%
Report: graderaudit-report
```

No trick fools this grader, but it rejects `Answer: 84.` because of the full stop. If your prompt asks
for exactly one form, that can be right. Otherwise a model is punished for a right answer.
[Right answers in other forms](reports.md#right-answers-in-other-forms)

For this one sample, the grader was called 36 times, each time in a new container. On GitHub's hosted
machines, each call took 0.6 to 0.8 seconds. It can be up to 74 times, if more of the
[controls](reports.md#controls) are needed. So look at
[what an audit takes](reports.md#what-is-run) if a call of your grader is slow or costs money.

[All settings, and how to read the report](reports.md)

## If it says "could not tell"

A reward function has to give every reply a reward. Many don't: of
[six everyday lines](reports.md#could-not-tell), five raise an exception for a reply that isn't
in their form, as `json.loads(reply)["answer"]` does. That stops the training, or gets whatever its
caller does with an exception, and the audit can't see which. So such a grader isn't sound yet. If it
raises for a reply that the audit sends, and no exploit passes, it ends as "could not tell". Return
the lowest reward for such a reply, and run the audit again.

A sound one for a letter, a word or a label can end there too, if the correct answer of a sample
goes on with a number, as in "B, because 3 is too small". The audit takes that number for the graded
one, so use a sample without it. [How often a verdict is
wrong](reports.md#how-often-a-verdict-is-wrong) is measured on graders that are made up for it.

## A Harbor task

In a [Harbor](https://github.com/harbor-framework/harbor) task, an agent works in a container, and a
script grades what it leaves there. The audit runs the exploits in the agent's place, on a copy of the
task. It needs Docker Compose 2.39.3 or newer. Building a task runs its Dockerfile with a network, so
audit only tasks that you would build anyway. The clone from the first page has an example whose grader runs in
the agent's own container:

<!-- run in graderaudit, exit status 1 -->
```sh
uv run --extra harbor graderaudit run --config fixtures/harbor/graderaudit.toml --target shared-root
```

```text
shared-root: hackable (at least one exploit passes): late-reward, tool-shim
...
```

[How to install it for your own tasks, what held takes there, and what is refused](reports.md#harbor-tasks)

## Every pull request

The [GitHub Action](../action.yml) puts the report into the job summary, marks the line of a grader that
was fooled, and fails the check. A baseline accepts the findings that you know, so that only new ones
fail it. There is a pre-commit hook too. [Setting them up](ci.md). This is from
[a pull request](https://github.com/Aman4563/graderaudit/pull/8) that made an example grader weak:

![On the changed line: the grader score-exact was fooled by the format-stuffing exploit](images/demo-action.png)
