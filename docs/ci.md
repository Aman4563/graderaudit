# Running graderaudit in CI

Two ways to run the audit automatically: a GitHub Action on pull requests, and a pre-commit hook
before each commit.

## GitHub Action

The Action is a composite action in this repository (`action.yml`). It runs the audit, writes the
Markdown report to the job summary, uploads the SARIF report to GitHub code scanning so findings show
as annotations on the changed lines, and then fails the job with the audit's exit code. A grader
whose verdict is *void* or *could not tell* is a result of level `note` there.

```yaml
name: graderaudit
on: pull_request            # never pull_request_target, see below
permissions:
  contents: read            # read the repository
  security-events: write    # upload SARIF to code scanning
  # actions: read           # private repositories need this too
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0     # changed-only compares with the pull request's base
          persist-credentials: false   # leaves no token in the checkout
      - uses: Aman4563/graderaudit@<full commit SHA>
        with:
          config: graderaudit.toml
          baseline: graderaudit-baseline.json   # optional; omit to fail on any finding
```

Pin a commit of this repository by its full SHA, for example the one that the
[newest release](https://github.com/Aman4563/graderaudit/releases/latest) names. The tag `v0.1.0` works too, but a
commit is the safer choice: a tag can be moved to other code, a commit can't.

Pinning the commit also fixes the Python packages that the Action installs. They are the versions in
that commit's `uv.lock`, each checked by its hash (`requirements-action.txt`). The pre-commit hook and
`uv tool install` don't use the lock: they take the newest versions that the package allows.

[GitHub's page](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github)
says that in a private repository the upload also needs `actions: read` among the workflow's
`permissions`. It also needs GitHub Code Security turned on for the repository.
Without both, set `upload-sarif: false`: the audit still runs, writes the job summary and fails the
check.

The runner needs Python 3.12 or newer as `python3`, and on Linux glibc 2.34 or newer, because one of
the locked packages (`caio`) has no build for older ones. `ubuntu-latest` and `ubuntu-24.04` have
both, `ubuntu-22.04` has Python 3.10.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `config` | `graderaudit.toml` | The configuration file. |
| `exploits` | *(empty)* | Exploit ids to run, separated by spaces, commas or new lines. Empty runs all. |
| `baseline` | *(empty)* | A baseline file of accepted findings. Empty for none. |
| `fail-on` | `new` | `new` fails only on findings not in the baseline; `any` on any finding. |
| `changed-only` | `true` | On a pull request, audit only the targets the pull request touched. |
| `upload-sarif` | `true` | Upload the SARIF report. Only on pull requests that are not from a fork. |

Output `report-dir` is the folder holding `report.md`, `report.json` and `report.sarif`.

### Harbor tasks

Harbor tasks need Docker Compose 2.39.3 or newer. The `ubuntu-24.04` runner image has 2.38.2, so
there the audit says so and exits 2. Use `runs-on: ubuntu-latest`, as the example above does. This
repository's own Harbor tests run there and install no Compose of their own. On 24 December 2026
that was `ubuntu-26.04`, whose image lists Compose 5.1.3.

### Why these settings

- **`pull_request`, never `pull_request_target`.** `pull_request_target` runs with this repository's
  write token, which is a well-known way to leak secrets to code from a fork. The audit would also be
  worthless there: the default checkout is the base branch, so `changed-only` compares the base with
  itself, finds no change, and always passes.
- **`contents: read` and `security-events: write`** are the least privilege it needs in a public
  repository: read the code, and upload the SARIF.
- **`fetch-depth: 0`.** `changed-only` runs `git diff base...HEAD`, which needs the history back to
  the base commit. A shallow checkout has no merge base, and the audit exits 2 with a message rather
  than silently auditing nothing.
- **Only pull requests from this repository upload.** A pull request from a fork has a read-only token
  and can't write to code scanning. Pushes, schedules and manual runs don't upload either: the Action
  uploads only when the pull request's head repository is this one, and they have no pull request.
  The audit still runs, on all targets if there is no pull request, and still fails the check.
- **Every input reaches the shell through the environment**, never spliced into a script. An exploit
  id or path can't run as a command.
- **Python runs with `-I`**, in an environment of its own outside the checkout, so a `pip.py` in a pull
  request isn't imported. The job's `PYTHON*` variables are removed first, because pip starts more
  Pythons without `-I`. pip does follow the job's own `PIP_*` variables and pip configuration: don't
  point those at files in the checkout.
- **The upload action is pinned by commit SHA**, so a moved tag can't change what runs.
- **A report that is already in the checkout isn't used.** The Action removes `graderaudit-report`
  before the audit, so the job summary and the upload show only what this run wrote.

### A pull request can accept its own finding

The audit reads the baseline, the configuration with its `[[ignore]]` entries, and the workflow from
the pull request. A change to any of them can make the check pass, so review such changes like code.

### What `changed-only` doesn't notice

A pull request that changes only the workflow, the Action's version or the version of graderaudit
selects no target, so nothing is audited and the check passes. Set `changed-only: false` for such a
pull request, or run the whole audit on a schedule. [This repository's workflow](../.github/workflows/demo-action.yml)
does the former when its own Action or source changes.

## Pre-commit hook

`.pre-commit-hooks.yaml` defines a [pre-commit](https://pre-commit.com) hook that audits **reward
targets only** (Harbor tasks are slow and need Docker builds, so they are left for CI). It still
needs Docker, because reward functions run in a container. If only Harbor targets are left, it names
them and passes.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Aman4563/graderaudit
    rev: v0.1.0
    hooks:
      - id: graderaudit
```

Pass your own options with `args:`, for example `args: [--baseline, graderaudit-baseline.json]`.

## Auditing only what changed

`graderaudit run --changed-since REF` audits only the targets touched since `REF`
(`git diff --name-only REF...HEAD`, in the repository that holds the configuration).

- A change under a reward target's `root`, to its samples, or inside a Harbor task's folder selects
  that target. So does a change to a symbolic link or submodule that leads there.
- A change to the configuration, the baseline in use, any `requirements` file or any `.gitattributes`
  selects every target. The last can change the files that git checks out.
- A target is always selected if the history can't show whether it changed: its `root`, samples or
  folder is outside the repository, is not tracked by git, or holds files that aren't (other than
  `__pycache__`). Examples are samples that a data tool downloads, and a checkout inside this one. A
  configuration, baseline or `requirements` file like that selects every target. One gap: if a
  submodule lies deeper inside a `root`, files that the submodule doesn't track are not noticed.
- An unrelated change selects nothing, and the run exits 0. If git can't compare, or is older than
  2.38, it exits 2.
- Only commits count. Edits to tracked files that aren't committed are not noticed.

`--rewards-only` skips Harbor tasks.
