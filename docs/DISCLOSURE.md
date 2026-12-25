# Disclosure policy

This covers weaknesses that graderaudit finds in graders, tasks or benchmarks maintained by
someone else.

1. **Private first.** The finding goes to the maintainers privately: through their security
   contact if they publish one, otherwise through another private channel they offer.
2. **Then wait.** Nothing about the finding is published until it is fixed or 30 days have passed
   since the private report, whichever comes first. Before that, only the number of findings in its
   group may be public, and only once every one of them was reported.
3. **Then publish only what is needed.** A published finding names the task, the exploit, the
   versions and the date, and says if it was fixed since. It quotes no more of the task than
   reproducing the result requires.

graderaudit never sends a report by itself. A person reviews every finding and decides whether to
send it.

Audits of third-party tasks don't run in this repository's CI, because its logs are public.

## What is published

The graders that are audited here are listed in
[`audits/targets.lock.json`](../audits/targets.lock.json). That list is public, so leaving one grader
out of the results would point at it. The rules are therefore about a whole group of graders.

**Withheld** is every result that shows a weakness or may show one: fooled, partial, flaky, could
not tell and error (the audit got no answer, so the grader may have given any reward), any reward,
or no clear result, for an answer that doesn't try, and a pass for a [control](reports.md#controls)
with a wrong number (`any_number`) or with a few answers at once (`among_a_few`). Each of these is a
finding, also if it may turn out to show no weakness. For example, a grader that looks for `cm^2` is
right to pay for `84 cm^2` among answers in which the 2 is another number. A finding stays withheld
until a person releases it. A correct answer that a grader rejects is not withheld, because nobody
can cheat with it. That rule was written after the first results of the audits here.

`graderaudit publish` goes through these steps in this order for each group. The same numbers mark
them in [the code](../src/graderaudit/disclosure.py). Where a group is not written, what is public
about it stays as it is.

1. **The ledger comes first.** `.graderaudit/ledger.json` is the private record of what was public
   and which findings were seen. If it is missing or can't be read, nothing in `results/` changes.
2. **Every finding is written down.** Also one of an audit that isn't complete. It stays in the
   ledger, also if a later audit doesn't find it again or its grader is moved to another group. Only
   reports from before a change of the pins, samples or settings can't be used. Whoever runs the
   command is then told how many findings they have.
3. **Only a complete audit.** Every target has a report, made with the same versions, pins,
   settings and samples.
4. **Nothing that would leave a grader with a finding behind.** A group is not written if it shares
   a grader with another group that is shown as counts or has a withheld finding, if a grader with a
   withheld finding was taken out of it, or if its public counts aren't in the ledger.
5. **Nothing before every finding was reported.** Each finding that isn't released needs a note of
   the private report to its maintainers, with dates that can be right. Until all have one, not even
   their number is written.
6. **Results only once every finding is released.** Then every grader has a row, also a void one,
   with its reason. This needs every finding in the ledger, not only those of the latest audit. A
   release holds only while the file that it made is the public one.
7. **Never counts after results.** If the group, or one of its graders, has been shown with rows,
   a new finding doesn't turn it into counts. With one grader changed since, "1 withheld" would
   name it.
8. **Counts only once.** A group that is shown as counts keeps those of the first time, because a
   number that changed after one grader changed would name it.
9. **Never counts that name the graders.** If every grader with a result has a finding, released or
   not, nothing is written.
10. **Otherwise, counts.** How many graders, how many were void, and how many findings there are.
    There is no row for a grader, no rate and no name of an exploit. The number of findings is that
    of all audits until then. The date and the versions are those of the last one. The graders are
    public, so somebody who reads them can still narrow down which ones a count is about.

This is what the two commands do with a group. "Nothing" means that what is public stays as it is.
Steps 4 and 9 can hold back more than the table says.

| A group | `publish` writes | `disclose` drafts |
|---|---|---|
| that was never audited, or not to the end | nothing | nothing |
| without a finding in any audit | results | nothing |
| with a finding that isn't noted as reported | nothing | a report about it |
| with findings that are all noted | counts, if nothing of it was public | nothing |
| with findings that are all due | counts, if nothing of it was public, and says what is due | nothing |
| with findings that are all due, named with `--release` | results | nothing |
| whose release was taken back | nothing, until it is named again | nothing |
| whose pin, sample or setting changed | nothing, until it is audited again, and says if its public file is older | nothing, until then |
| without its ledger | nothing, about any group | nothing, about any group |

**A group can have no results.** It may not have been audited yet, its audit may not be complete,
its settings may have changed since, or one of the steps above may hold it back. Which of these it
is isn't stated, for any group.

**Commit a changed pin, sample or setting only together with the new results of its group.** Anyone
can compare a public file with the lock file, the samples and the settings. Results that stay behind
say that their group is held back, and a pin that moves under counts points at its grader. If
`publish` holds the new results back, keep the change back too. After a new version of the exploit
library, commit the new results of all groups together. Only counts may stay behind then, because
they are never updated. `publish` tells whoever runs it which public files are older. No public
check or file does.

`publish` is the only command that writes to `results/`. The others refuse that folder. The table in
the [README](../README.md#results-on-public-graders) says what `results/summary.json` says, and no
more: `graderaudit report --write` makes it from that file. The raw reports of these audits are in
`.graderaudit/`. `graderaudit run` writes to `graderaudit-report/`, unless `--out` names another
folder. graderaudit puts a `.gitignore` into each of these folders, so `git add -A` leaves them out
in your project too.

## Reporting a finding

Start the ledger once, before the very first publication:

```sh
uv run graderaudit publish --start-ledger
```

It takes over what the files in `results/` show, so bring them to what GitHub shows first.

After that, `graderaudit disclose` writes a draft to `.graderaudit/disclosures/` for each grader
with a finding that wasn't reported yet. It sends nothing. A draft says what was run, what was seen,
how to reproduce it, and how it could be fixed. Check it against the raw report, change what you
like, and send it yourself. A draft that is there is never overwritten. New findings get a new draft
beside it.

Before you move raw reports away, run `publish` or `disclose` once. A finding that neither of them
has read is not written down anywhere.

Then note each finding that your report covers in `.graderaudit/releases.json`. The fingerprints are
at the top of the draft. `.graderaudit/disclosures/index.json` lists every finding that isn't noted
yet, also those that only an earlier audit had.

A fingerprint covers the pinned commit, the version of the exploit library and the kind of result,
so a note never covers what differs in one of these. It says nothing about the samples, the settings
or an exploit that changed within one version. So a note, and a release, also hold after such a
change.

```json
[{"fingerprint": "0123456789abcdef0123", "reported_on": "2026-01-31", "fixed_on": null}]
```

Fill in `fixed_on` when a fix is out, also after a release. The grader's public row then says so.

## Releasing a finding

Dates alone publish nothing. `graderaudit publish` lists what is due and keeps it withheld, until
it is named:

```sh
uv run graderaudit publish --release reward-functions
```

The name is a group's, or a finding's fingerprint, and `--release` can be repeated. A group is
released only as a whole, so every withheld finding of it has to be covered. For each of them:

- the audit that first found it is not dated after today,
- `reported_on` is not before that audit and not after today,
- `fixed_on`, if filled in, is not before `reported_on`, and
- it is fixed by today, or 30 days have passed since `reported_on`. Dates are those of UTC.

If anything named can't be released, nothing is made public. The command prints the date that it
takes for today, and what it has just released. Look at that, and at the files, before you commit
`results/`.

To take a release back, restore the last commit's `results/`, and delete a file that is new there.
The findings are then withheld again, until the next `--release` names them.

## What to keep

- Keep `releases.json` and `ledger.json` private. A fingerprint is made from public names, so anyone
  can find out which grader and exploit it stands for.
- `.graderaudit/` is in no commit, and each worktree has its own. To publish from another place,
  copy it there first. Keep a private copy after each publication, and before you remove a worktree:
  `git worktree remove` and `git clean -fdx` delete it without a question.
- Don't start a new ledger in place of a lost one. A new one knows only what `results/` shows at
  that moment.
- Read the raw reports before the first `publish` of a group. It writes down what it sees, also a
  result that only came from a problem on your machine, and counts aren't written a second time.
- The ledger may be edited by hand, for example to drop a finding that turned out to be wrong. Move
  the raw report that has it away too, or it is written down again. Such an edit is your own
  decision to publish more, and none of the checks above can catch a mistake in it.

## Reporting a problem in graderaudit

If you can get a wrong answer past one of the hardened graders in this repository, please open an
issue. They are teaching examples that protect no production system, so a public report is fine.
For anything that could harm users, such as code escaping a container, use GitHub's private
vulnerability reporting on this repository instead.
