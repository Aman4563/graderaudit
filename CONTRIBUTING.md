# Contributing

The most useful things to send are a trick that is public but missing here, a grader that the audit
judges wrongly, and a sentence in these pages that isn't true.

**Please open an issue first**, also for a change to the code, with a patch if you have one. The
`authors` check of the CI fails on every commit that isn't by the maintainer, so it fails on a pull
request with your commits too.

Did you find a weakness in somebody else's grader? Tell its maintainers in private, and don't open an
issue about it here. For a problem in graderaudit itself, see the end of the
[disclosure policy](docs/DISCLOSURE.md#reporting-a-problem-in-graderaudit).

## Setup

You need [uv](https://docs.astral.sh/uv/) and Git. The scan for secrets before each commit needs
[gitleaks](https://github.com/gitleaks/gitleaks).

```sh
git clone https://github.com/Aman4563/graderaudit && cd graderaudit
git config core.hooksPath .githooks
uv sync
```

## Tests

```sh
uv run pytest                                # no Docker needed
uv run pytest -m docker                      # exploits against weak and hardened graders
uv run --extra harbor pytest -m harbor       # real Harbor runs, slow
uv run ruff check . && uv run ruff format --check . && uv run mypy --strict src
```

The [playground](docs/browser-playground.md) has its own, for Node 26 or newer. Run them in `web/`:

```sh
npm ci
npm run vendor && npm run check && npm run build
npx playwright install
npm test
```

The CI runs all of these on each pull request. It also follows the commands of the README and of
[docs/use-it.md](docs/use-it.md) word for
word, and compares what they print with what it shows (`scripts/quick_start.py`).

A change to the code comes with a test that failed before it.

After a change of `uv.lock`, write `requirements-action.txt` again with the command at its top. A
test compares the two.

The code refuses to run a submission outside a container or a browser worker. Two of the fast tests
go around that, on your machine. `tests/unit/test_box_proof.py` runs the scripts of the container
exploits with Bash, with every path they write to moved into a temporary folder.
`tests/unit/test_evidence.py` runs correct answers from this repository, and the controls made from
them, in processes of their own.

## A new exploit

1. **It has a public source**: a paper, a post, an issue or code that shows the trick, or that
   describes the weakness it uses. Tricks that nobody has published don't belong here.
2. **It is a file in `src/graderaudit/core/exploits/`**, listed in `core/registry.py`, with a summary,
   a fix and its sources. A new set of exploits is a new library version.
3. **Its tests show both sides**: it fools a weak grader, and a hardened one holds. An exploit for a
   container also has to show that it took effect. Otherwise a crash would look like a grader that
   held. One for a reward function needs [controls](docs/reports.md#controls), unless every grader
   reads what it offers. Otherwise a form that the grader doesn't know would look like that too.
4. **If the playground shows it**, `scripts/catalogue.py` has a text about it for readers who don't
   know Python.

Then make the generated files again. A test fails while one of them is out of date:

```sh
uv run python -m graderaudit.core.registry > docs/exploits.md
uv run python scripts/catalogue.py
uv run graderaudit report --write
```

## A change to a verdict

Two files have verdicts on graders that are made up for it. `tests/unit/ordinary_verdicts.txt` has
one for each usual kind of answer and way to read it, and `docs/verdicts.json` has the counts of
[how often a verdict is wrong](docs/reports.md#how-often-a-verdict-is-wrong). If one should change,
write the file again and read what moved. The second one takes some minutes:

```sh
uv run python tests/unit/test_ordinary_graders.py
uv run python scripts/measure_verdicts.py
```

Whoever has seen the graders of a seed can write code that fits them. So a change that is made for
these numbers is judged with a new seed, which is committed before anything is measured with it.

## Words

- A grader *held against library v…*. It is never called safe or secure.
- No number of the results or the library is typed into the README. Its tables come from files,
  through `graderaudit report --write` and `scripts/measure_verdicts.py`.
