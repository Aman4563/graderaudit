# Running graderaudit in CI

Two ways to run the audit automatically: a GitHub Action on pull requests, and a pre-commit hook
before each commit.

## GitHub Action

The Action is a composite action in this repository (`action.yml`). It runs the audit, writes the
Markdown report to the job summary, uploads the SARIF report to GitHub code scanning so findings show
as annotations on the changed lines, and then fails the job with the audit's exit code.

```yaml
name: graderaudit
on: pull_request            # NOT pull_request_target: that runs your write token against fork code
permissions:
  contents: read            # read the repository
  security-events: write    # upload SARIF to code scanning
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0     # --changed-only diffs against the pull request's base
      - uses: Aman4563/graderaudit@v0.1.0
        with:
          config: graderaudit.toml
          baseline: graderaudit-baseline.json   # optional; omit to fail on any finding
```

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `config` | `graderaudit.toml` | The configuration file. |
| `exploits` | *(empty)* | Exploit ids to run, separated by spaces or commas. Empty runs all. |
| `baseline` | *(empty)* | A baseline file of accepted findings. Empty for none. |
| `fail-on` | `new` | `new` fails only on findings not in the baseline; `any` on any finding. |
| `changed-only` | `true` | On a pull request, audit only the targets the pull request touched. |
| `upload-sarif` | `true` | Upload the SARIF report. Skipped on forks. |

Output `report-dir` is the folder holding `report.md`, `report.json` and `report.sarif`.

### Why these settings

- **`pull_request`, never `pull_request_target`.** `pull_request_target` runs with this repository's
  write token against code from the fork, which is a well-known way to leak secrets. This Action is
  built for `pull_request`, with a read-only token.
- **`contents: read` and `security-events: write`** are the least privilege it needs: read the code,
  and upload the SARIF.
- **`fetch-depth: 0`.** `changed-only` runs `git diff base...HEAD`, which needs the history back to
  the base commit. A shallow checkout has no merge base, and the audit exits 2 with a message rather
  than silently auditing nothing.
- **Forks don't upload.** A pull request from a fork runs with a read-only token and can't write to
  code scanning, so the upload step is skipped when the pull request's head repository is not this
  one. The audit still runs and still fails the check; only the code-scanning annotations are
  skipped.
- **Every input reaches the shell through the environment**, never spliced into a script. An exploit
  id or path can't run as a command.
- **The upload action is pinned by commit SHA**, so a moved tag can't change what runs.

## Pre-commit hook

`.pre-commit-hooks.yaml` defines a [pre-commit](https://pre-commit.com) hook that audits **reward
targets only** (Harbor tasks are slow and need Docker builds, so they are left for CI). It still
needs Docker, because reward functions run in a container.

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
(`git diff --name-only REF...HEAD`). A change under a reward target's `root`, to its samples, or
inside a Harbor task's folder selects that target; a change to the configuration, a baseline, or any
`requirements` file selects every target. An unrelated change selects nothing and the run exits 0.
`--rewards-only` skips Harbor tasks.
