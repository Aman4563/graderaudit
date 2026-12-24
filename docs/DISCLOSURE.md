# Disclosure policy

This covers weaknesses that graderaudit finds in graders, tasks or benchmarks maintained by
someone else.

1. **Private first.** The finding goes to the maintainers privately: through their security
   contact if they publish one, otherwise through another private channel they offer.
2. **Then wait.** Nothing about the finding is published until it is fixed or 30 days have passed
   since the private report, whichever comes first.
3. **Then publish only what is needed.** A published finding names the task, the exploit, the
   versions and the date, and quotes no more of the task than reproducing the result requires.

graderaudit never sends a report by itself. A person reviews every finding and decides whether to
send it.

Audits of third-party tasks don't run in this repository's CI, because its logs are public.

## What is published

The graders that are audited here are listed in
[`audits/targets.lock.json`](../audits/targets.lock.json). That list is public, so leaving one grader
out of the results would point at it. The rules are therefore about a whole group of graders:

- **Withheld** is every result that shows a weakness or may show one: fooled, partial, flaky and
  could not tell, and any reward for an answer that doesn't try. It stays withheld until step 2 above
  is done for it. A correct answer that a grader rejects is not withheld, because nobody can cheat
  with it.
- **While anything in a group is withheld, only counts are published:** how many graders, how many
  were void, and how many findings are withheld. There is no row for a grader and no name of an
  exploit. After that, every grader has a row, also a void one, with its reason.
- **A group can have no results.** It may not have been audited yet, its audit may not be complete,
  its settings may have changed since, or the counts alone would say which graders have a finding.
  Which of these it is isn't stated, for any group.

`graderaudit publish` applies these rules and is the only command that writes to `results/`. The
others refuse that folder. They keep raw reports in `.graderaudit/`, which git ignores.

## Reporting a finding

`graderaudit disclose` writes a draft to `.graderaudit/disclosures/` for each grader with a finding
that wasn't reported yet. It sends nothing. A draft says what was run, what was seen, how to
reproduce it, and how it could be fixed. Check it against the raw report, change what you like, and
send it yourself. A draft that was changed isn't overwritten.

Then note each of its findings in `.graderaudit/releases.json`. The fingerprints are in
`.graderaudit/disclosures/index.json`:

```json
[{"fingerprint": "0123456789abcdef0123", "reported_on": "2026-01-31", "fixed_on": null}]
```

Fill in `fixed_on` when a fix is out. The next `graderaudit publish` takes both dates into account.

- Keep `releases.json` private. A fingerprint is made from public names, so anyone can find out which
  grader and exploit it stands for.
- The folder is on one machine only. Without its raw reports, a group can't be published in full
  later, so keep a private copy.

## Reporting a problem in graderaudit

If you can get a wrong answer past one of the hardened graders in this repository, please open an
issue. They are teaching examples that protect no production system, so a public report is fine.
For anything that could harm users, such as code escaping a container, use GitHub's private
vulnerability reporting on this repository instead.
