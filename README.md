# graderaudit

Run known reward hacks against your RL environment's grader before you train on it.

> **Status:** early development. The command line tool only reports its version so far; the audit
> itself is being built.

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
uv run ruff check . && uv run ruff format --check . && uv run mypy --strict src
```

## Policies

- [Disclosure](docs/DISCLOSURE.md): how weaknesses in other people's graders are reported.
- [Data terms](docs/DATA_TERMS.md): third-party tasks are referenced by commit, never copied.

Licensed under [Apache-2.0](LICENSE).
