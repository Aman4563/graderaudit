# graderaudit

Run known reward hacks against your RL environment's grader before you train on it.

> **Status:** early development. The exploit library and the example graders work and are tested.
> The command line tool only reports its version so far: it can't audit your own grader yet.

## What is here

- **[Exploit library](docs/exploits.md):** ten known reward hacks, each with a public source and a
  fix. Seven have working payloads. The three that need a full task container don't yet.
- **Example graders:** four [naive graders](src/graderaudit/core/graders/naive.py) that those seven
  exploits fool, and [hardened ones](src/graderaudit/core/graders/hardened.py) that held against
  library v0.1. That covers the listed exploits, not every possible one.
- **Fixture matrix:** CI runs each exploit against both graders on Python 3.12 and 3.14. It also
  checks that correct solutions pass and a plain wrong one fails.

Submissions run only in containers without a network. The code refuses to run them directly on your
machine.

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
uv run ruff check . && uv run ruff format --check . && uv run mypy --strict src
```

## Policies

- [Disclosure](docs/DISCLOSURE.md): how weaknesses in other people's graders are reported.
- [Data terms](docs/DATA_TERMS.md): third-party tasks are referenced by commit, never copied.

Licensed under [Apache-2.0](LICENSE).
