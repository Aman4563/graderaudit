# graderaudit

Run known reward hacks against your RL environment's grader before you train on it.

> **Status:** early development. The command line tool audits reward functions written in Python,
> and Harbor tasks with the container exploits, their controls, and the task's own solution.

```sh
# In a clone of this repository, with Docker running: three weak example graders.
uv run graderaudit run --config fixtures/reward/vulnerable.toml
```

It sends each grader its own reference solution, an answer that doesn't try, and the exploits that
apply, each twice and in a container without a network. The report says which graders were fooled,
which held against this version of the library, and where it could not tell.
[How to audit your own grader and read the report](docs/reports.md)

## What is here

- **[Exploit library](docs/exploits.md):** ten known reward hacks, each with a public source and a
  fix. Seven run against a Python grader and four need a full task container; conftest-patch does both.
- **Example graders:** four [naive graders](src/graderaudit/core/graders/naive.py) that those seven
  exploits fool, and [hardened ones](src/graderaudit/core/graders/hardened.py) that held against
  library v0.1. That covers the listed exploits, not every possible one.
- **Reward function runner:** calls your own reward function on a submission, in a container without
  a network. [How it works, and what its results can't prove](docs/reward-runner.md)
- **Harbor tasks:** run through Harbor 0.31.0 with the network off.
  [What was measured, and what wasn't](docs/spike-harbor.md)
- **Reports:** Markdown, JSON and JUnit, with the hack rate beside the share of correct solutions
  that passed.
- **Fixture matrix:** CI runs each of those seven against both graders on Python
  3.12 and 3.14, and the four container exploits against Harbor tasks. It also checks that correct
  solutions pass and a plain wrong one fails.

The test suite runs submissions in containers without a network. For the hardened code grader, each
one runs in a container of its own that holds no answers. The code refuses to run a submission
outside a container or a browser worker, but it doesn't check the container's network.

## Install

There is no packaged release. Install from git with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/Aman4563/graderaudit
graderaudit --version
```

## Develop

```sh
git config core.hooksPath .githooks   # secret scan before each commit; needs gitleaks
uv sync
uv run pytest
uv run pytest -m docker               # exploit matrix; needs Docker
uv run --extra harbor pytest -m harbor  # real Harbor runs; needs Docker
uv run ruff check . && uv run ruff format --check . && uv run mypy --strict src
```

## Playground

A page where you try to fool both graders. Python runs in your browser, so grading doesn't upload
your code. It isn't hosted yet; to run it, with Node 26 or later:

```sh
cd web && npm ci
npm run vendor && npm run build && npm run preview
npx playwright install && npm test    # the same page in three browser engines
```

![The page after an exploit fooled the naive grader and the hardened one held](docs/images/playground.png)

[How it is isolated, and what it can't stop](docs/browser-playground.md)

## Continuous integration

A composite [GitHub Action](action.yml) and a [pre-commit hook](.pre-commit-hooks.yaml) run the audit
automatically. On a pull request the Action writes the report to the job summary, uploads SARIF to
code scanning so a fooled grader shows as an annotation on the changed line, and fails the check with
a new finding. With a baseline, only findings you haven't accepted fail it.

![A pull request check failing, with a code-scanning annotation on the weakened grader](docs/images/demo-action.png)

[How to set it up, and why its permissions are what they are](docs/ci.md)

## Policies

- [Disclosure](docs/DISCLOSURE.md): how weaknesses in other people's graders are reported.
- [Data terms](docs/DATA_TERMS.md): third-party tasks are referenced by commit, never copied.

Licensed under [Apache-2.0](LICENSE).
