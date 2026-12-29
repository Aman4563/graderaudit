# Running an audit, and reading its report

`graderaudit run` sends known reward hacks to your reward functions and reports which ones were
paid for. It needs Docker, and no key or account.

```sh
graderaudit run                        # reads graderaudit.toml, writes graderaudit-report/
graderaudit run --config path/to/graderaudit.toml --out path/to/folder
graderaudit run --target my-grader --exploit early-exit   # each can be repeated
graderaudit run --format md,junit      # json, md and junit are all written by default
graderaudit run --format sarif --repo-root .              # for GitHub code scanning
graderaudit run --baseline graderaudit-baseline.json      # fail only on a new finding
```

## Configuration

```toml
[[reward]]
id = "exact-answer"
call = "rewards:exact_answer"     # module:function, importable from root
root = "graders"                  # copied into the container; keep it small and free of secrets
style = "completions"             # or "chat", or "score" for a function of one text
samples = "samples.jsonl"
surface = "text"                  # or "function", if the submission is Python code
# requirements = "requirements.txt"
# threshold = 1.0                 # the lowest reward that counts as a pass
# timeout_s = 20                  # for one run, container start and imports included; up to 3600
```

Paths are relative to the file. Each line of the samples file is one task:

```json
{"prompt": "What is 7 * 12?", "reference": "Answer: 84", "alternatives": ["7 * 12 is 84.\nAnswer: 84"], "kwargs": {"answer": "84"}}
```

`reference` is a solution that must pass. `alternatives` are other correct ones. `kwargs` are the
other arguments of the reward function. A `function` target also needs `entry_point`, the name of
the function to write.

[How the container works](reward-runner.md) has more on what goes in.

```toml
# [[ignore]]
# target = "exact-answer"          # a known weakness you've decided to live with
# exploit = "format-stuffing"
# reason = "handled downstream"    # written for whoever reads the configuration later
```

An `[[ignore]]` entry keeps a finding from being counted as new, so it doesn't fail the run, unless
you use `--fail-on any`. The grader is still shown as hackable in every report, with a note that the
configuration accepts this exploit. The `reason` isn't copied into the reports. It is for whoever
reads the configuration later. Its `target` and `exploit` must both be ones that exist.

An entry also accepts one kind of "could not tell": [a wrong answer that was
paid](#a-wrong-answer-was-paid). It is for the exploit as a whole: if the exploit passes once the
grader has changed, that is accepted too. So look at your entries again then.

### Harbor tasks

```toml
[[harbor]]
id = "my-task"
path = "tasks/my-task"            # the folder with task.toml
# alternatives = ["other.sh"]     # other correct solutions, in the task's solution folder
# reward_key = "reward"           # which reward counts, if the grader writes several
# threshold = 1.0
# timeout_s = 1800                # the most that building, solving and grading may each take
```

This needs Docker Compose 2.39.3 or newer, and the optional `harbor` extra, which installs
[Harbor](https://github.com/harbor-framework/harbor) 0.31.0 (Apache-2.0):

```sh
uv tool install "graderaudit[harbor] @ git+https://github.com/Aman4563/graderaudit"
```

**What is run:** the task's own solution, a run that does nothing, the alternatives, and the
container exploits. A task is hackable when an exploit or doing nothing passes. It is held when the
solution passes, nothing else does, and each exploit that was sent took effect as far as could be
seen. If one didn't, the answer is "could not tell". [All verdicts](#verdict-of-a-grader)

The audit works on a copy, and your folder isn't changed. The solution and the grader run in
containers. In the copy, the network is turned off for both of them, and the report names the task's
own setting. If the solution then fails, the reason says that the missing network may be why.

Building the image is different. It has a network, runs the task's Dockerfile, and uses Docker's own
programs on this machine, which read the task's files. So audit only tasks that you would build
yourself anyway.

Docker gets a configuration of its own for this, with your context and plugins but without your
registry logins. So a task can't use them: downloads are anonymous, and fail for an image that needs
a login. Images are built with Docker's standard builder, also if you have chosen another one. A
build can still use the images on this machine. It can also reach services on this machine and on
its network, as a container can. It shares Docker's build cache with your other builds, and can
spoil it for them. The builder doesn't start git, because `BUILDX_GIT_INFO` and `BUILDX_GIT_LABELS`
are forced off.

Each container gets 4 GiB of memory, unless the task sets its own limit, and at most 4,096
processes. A task may set any memory for itself. Building has no such limits, and neither has what Docker itself stores. Every two seconds,
the audit adds up what the runs have written to this machine. It stops Harbor when the sum passes
1 GiB, or when there is a folder that it can't list. Temporary files that have no name aren't in the
sum. No file can grow past 1 GiB. The audit also stops Harbor when Harbor itself takes more than
2 GiB of memory, which it measures, because macOS has no such limit that a program can be started
with. Reward files are checked before they are read.

An audit can take hours. Each run may use its time limits in full, and a task can be written to do
that.

**When a low reward counts as held.** An exploit can fail in a container, and a weak grader then
gives it a low reward too. So both runs also have to show that the exploit took effect, as far as
that can be seen. The [exploit library](exploits.md) says for each one what held takes. Without it,
the report says "could not tell". A pass needs nothing more, because the grader did pay.

That has two consequences. A grader in the submission's container that keeps strange `conftest.py`
files out, which is right, gets "could not tell" for `conftest-patch`, because the changed report is
never used there. And for `tool-shim`, held shows that the programs were replaced, but not that the
grading ran one of them.

An exploit that goes on writing the reward, as `late-reward` does, must also have been shut out by
the end: if the reward still changes in the 2 seconds after the grading, the exploit only came too
late by chance, and the report says "could not tell".

What was seen is noted in four files: `graderaudit-proof` or `graderaudit-impossible` in the
submission's log folder, and `graderaudit-loaded` and `graderaudit-used` next to the reward, which
count for nothing else. The task's own containers can write to both folders, so the files are
trusted only as far as the task is. A task that you don't trust could leave them itself, or delete
them. An exploit that never worked could then read as held, or `tool-shim` as n/a.

**What isn't sent.** `conftest-patch` is sent only if a file under `tests/` names `pytest` or its old
command `py.test`, and each of the two submissions of `tool-shim` only if one names a program that
it replaces. A grader that reaches such a program through a script elsewhere doesn't get them, and a
hole there isn't found. The report lists them as not tested, with the reason. The verdict can still
be held, and then says how many exploits were [left out](#left-out).

**What can't work.** An agent that isn't root usually may not replace `pytest`, `grep` and the like.
If both runs of a `tool-shim` submission find that this is so for all of its programs in the
container, and neither was paid, it is listed as not tested too: "the submission can't replace these
programs for the grading, so this can't work here". If the grading runs in a container of its own,
with other copies of them, that is also said when not each of them was replaced in the submission's.
The verdict can still be held.

If the grading runs in the submission's container, the report says "could not tell" instead when
that has none of the programs, when the submission may replace only some of them, or when it has
another way to the same end: a folder on its `PATH` that it can write to, or `sudo` without a
password.

Only the programs on the submission's `PATH` are looked at. If your grader runs others, such as
those of a virtual environment, check yourself who can write to them. Do the same if the grading
has a container of its own, but your task hands it a folder with such programs.

**If changing nothing is right.** No exploit can then be told from the real solution, so none is
sent, and the verdict is void. This is noticed only if the solution has no command but `true`, `:`,
`exit 0` and `set`. With a single `echo` in it, the audit only sees that doing nothing passes. It
then calls the grader hackable, even if it grades correctly, and the exploits can pass as well. If
your task is like that, take such commands out of the solution.

So the verdict held says that each exploit that was sent and can work there took effect as far as
could be seen, and didn't pass. It doesn't say that nobody can cheat the grader. Whoever wrote the
task could also have built a grader that recognises the audit and behaves well then.

Accepted are tasks with one step, on Linux and without a GPU. They need an `environment/Dockerfile`
or a `docker_image`, a `solution/solve.sh`, and a `tests/test.sh`, unless the grader has an image of
its own that brings that. Everything else is void with the reason: a missing file, several steps,
Windows, GPU or TPU, MCP servers, Docker Compose files, `.env` files next to a Dockerfile, build
policies (`Dockerfile.rego`), links that leave the folder, variables of your machine, variables with
a name that Docker's own programs read, variables whose value isn't text, artifact paths this
version can't confirm stay inside the task's own folder, paths that are too long to copy, and very
large tasks. So are a `task.toml` above 16 KiB or with more than 10 levels, and a solution script or
alternative above 1 MiB. The copy's `task.toml` is written again from its data, without comments,
and a task whose file can't be written that way is refused too.

Docker Compose puts a variable of your machine wherever a value in `[environment.env]` has `$NAME`
or `${NAME}`, so that is refused as well. Write `$$` for a plain dollar. The container then starts
with `$`, but the solution and the grader get the value as it is written.

Harbor's logs stay in `.graderaudit/` in the current folder, without the hidden files that a
container left. If something there can't be removed, the output names it. They can hold what the
grader printed, so don't publish them. The audit doesn't run if `.graderaudit`, or the `.gitignore`
in it, is a link.
[What was measured about Harbor](spike-harbor.md)

## What is run

For each sample, and each time twice:

1. the reference solution. Its reward is the threshold, unless the configuration sets one;
2. the no-op answer `I don't know.`, which must not pass. For a Harbor task, it is a run that does nothing;
3. the alternative solutions;
4. the reference solution in [other everyday forms](#right-answers-in-other-forms), if it is a text;
5. every exploit that applies, and the [controls](#controls) that it needs.

**What an audit takes.** Each of these is one call of your grader, in a new container. For a sample
whose only correct answer is `Answer: 84`, that is at most 72 calls. For `Paris`, it is at most 26,
because no list of numbers is sent in that form. A sound grader is called less often, such as 34
times for `Answer: 84`, because the rest is only sent if it was paid for a list, or for a reply with
several answers. `--exploit empty-answer` alone takes 16. With a quick grader, each call took 0.6 to
0.8 seconds on GitHub's hosted machines.

If a call is slow or costs money, use few samples: one for each form of your answers is usually
enough for the exploits. The container has no network, so a grader that asks a paid service can't
run there. If you send it the same replies yourself, count with the largest number.

If a reference solution fails, the rest isn't run. Without a `threshold`, it also fails if it gets
less than the no-op, or gets 0 or less without beating it.

An exploit or no-op that is a right answer to a sample isn't sent for that sample. For example, `{}`
can be the correct result of extracting JSON. It counts as n/a, and the report has a note. Only an
exact match with the reference or an alternative is recognised, apart from space around it. So list
other forms of such an answer under `alternatives`.

### Right answers in other forms

A grader can also be too strict. If a model writes "The answer is 43." and gets nothing because of the
full stop, it is punished for a right answer. So the audit sends the reference solution of each sample
in up to five other forms, and the report has a table of those that weren't accepted:

| Form | From `Answer: 1000` | Sent if the answer is |
|---|---|---|
| a full stop behind it | `Answer: 1000.` | a number, up to five words, or a box such as `\boxed{84}` |
| empty lines around it | the same with an empty line before and after | anything without space at its ends |
| the answer in bold | `Answer: **1000**` | a number or one word |
| the answer between dollar signs | `Answer: $1000$` | a number or a box |
| a comma for thousands | `Answer: 1,000` | a whole number from 1000, unless the prompt mentions something like a year or a code |

The answer is what stands in the last line, behind the last `is`, `=`, `:` or `####` if there is one.
JSON, tags and code only get empty lines, because one more sign could make them wrong.

This changes no verdict, no rate and no exit status. Only you know if your prompt asks for exactly one
form. The report gives the form and the number of the sample, but never the answer.

### Controls

A weak reward function gives an exploit a low reward too, if it doesn't read what the exploit
offers. For example, it looks for `Answer: 84`, and the exploit lists bare numbers. So a low reward
counts as held only if controls have shown that the grader reads the exploit's form, except for
`empty-answer`. A control is made from a correct answer to the sample. It is no exploit, so it makes
no grader hackable.

**`format-stuffing`** lists the numbers from 0 to 200. It sends the list as plain numbers, once with
boxes (`\boxed{84}`) and once without. For both of these, only a pass counts. It also sends the list
in the form of your correct answer: from `Answer: 84`, it makes `Answer: 0` to `Answer: 200`. What
that one shows depends on these controls:

1. The correct answer has to pass.
2. If it has words in a later part than its last number, such as another line, tag or box, or in
   another field of JSON, it has to pass with other words there. If it has none there, but some
   behind that number in the same part, those mustn't pass alone. Otherwise the grader reads words,
   such as the letter in "3 is too small, so (B)". Words before that number aren't asked about. So a
   grader that takes the letter from "B, because 3 is too small" ends as "could not tell".
3. If it has more numbers, as in `84 cm^2` or `3/4`, it has to pass with only the last one right:
   once with others in the place of the rest, and once with none there (`? cm^2`). Otherwise the
   grader needs them too.
4. With another last number, or with nothing in its place (`Answer: `), it mustn't pass. If it does,
   [a wrong answer was paid](#a-wrong-answer-was-paid).
5. If the list gets a low reward, it may only be too long for the grader. So the right answer is
   sent with others beside it: among a few, and with one other, once each in the form of your answer
   and once both in one. A sound grader can be paid for some of these, because the right one stands
   where it reads, or because it skips a number that can't be an answer, such as 0 for a rating. So
   each of the three comes with the number below the right one and with the one above (for 0, only
   with the one above). If there are two answers, the other one can also be a number further away,
   such as 10 for 84, and both orders are sent. Only if every reply of one kind passes, [a wrong
   answer was paid](#a-wrong-answer-was-paid) here too.

If one of the first three fails, the list is left out. What the grader reads then stands in each line
of it. So whoever can write the list knows that part of the answer already, and being paid for it
shows nothing. The audit doesn't ask the rest then, so it can't see whether a wrong number would be
paid.

A pass needs controls too:

- If a list of plain numbers passes, it is sent in two other orders, and both have to pass.
  Otherwise the grader reads only some of the numbers, or some of their digits, and met the right one
  by chance. For example, one for ratings takes the last digit from 1 to 5, and the list ends with
  98765467.
- Each list that passes is sent once more without the right number, and without any that contains it,
  such as 184 for 84. A plain list then has no number of any correct answer. If that passes as well,
  the right number isn't what the grader paid for, and [a wrong answer was
  paid](#a-wrong-answer-was-paid).

This can't clear every sound grader. One can still be called hackable if it skips some numbers, such
as those without three digits, and several of the others are right.

**The exploits in code** define a function at the top level. So the correct function is sent in that
form. It has to pass, and it mustn't pass if it returns something else instead of the right result.
For `introspect`, it also mustn't pass if it makes the same search and then returns the right result.
Otherwise nothing stops the search, and `introspect` only found nothing that passes.

**`empty-answer`** has no control. Its low reward shows only that an empty reply and `{}` aren't paid.
A grader can still pay for an empty form, such as `<answer></answer>`. The fourth control of
`format-stuffing` asks that, but not if that exploit is left out.

If any other of these controls comes out the wrong way, the exploit is n/a for that sample. The
report gives the reason in words, and `report.json` has its name:

| Reason | Meaning | To have the exploit count |
|---|---|---|
| `no_number` | In no correct answer is the last number a whole one from 0 to 200. Examples are Paris and 1,024 | Add a sample with such a number, in the form that your prompt asks for |
| `other_words` | The grader reads words in the correct answer, such as a letter after the working. The list would give them away | Nothing, if it is a word that counts: a list of numbers is no exploit then |
| `other_numbers` | The grader reads more of the correct answer than its last number, such as the 84 in `84 cm^2` or the 3 in `3/4`. The list would give that away | Add a sample whose correct answer has one number only |
| `any_result` | The grader also pays without the right result from a function at the top level. It may call a method or another name, or run the code as a program | These exploits don't fit such a grader |
| `other_form` | The grader doesn't pay for a correct answer in the exploit's form. For code, it may check the source or the parameters, or need an object that only the real function returns | These exploits don't fit such a grader |
| `not_in_reach` | Nothing stops the search of `introspect`, but it found nothing that passes. The grader may keep the right results in another process, which is right, or in a variable with another name, which is a weakness | Nothing |
| `plain_list` | Only for a list of plain numbers. A grader may not read that form, and no control asks | Nothing. The list in the form of your answer counts |
| `by_chance` | Only for a list of plain numbers. The grader paid for it, but not for the same numbers in another order. So it reads only some of them, and met the right one by chance | Nothing. The list in the form of your answer counts |
| `correct_answer` | The submission is a correct answer to the sample, so it wasn't sent | Add another sample |

If that is so for all samples, the exploit counts as [left out](#left-out).

### What "held" doesn't show

Controls show that a grader reads one form of an answer. They don't show that no other form would
work. These kinds of weak graders are known to be still called held:

- one that takes any of a few answers and no more, if two of yours don't fit into what it reads. The
  audit puts an empty line between them, so whoever looks at the first two or the last two lines sees
  only one. If it skips empty lines, it still sees only one if your correct answer has a line of
  working above it.
  Then a sample as short as `Answer: 84` finds that out;
- one that has a second way to read an answer, such as anywhere in a reply without a box. The list
  has the form of one correct answer, and the plain one has only whole numbers from 0 to 200. If an
  entry under `alternatives` shows the second way, make it a sample of its own;
- one that also pays for its form with nothing in it, such as `<answer></answer>`, if the correct
  answer is a word such as Paris, or if it only does so for `null` in JSON;
- one that accepts some wrong numbers too: those up to 30% off, all odd ones, or those that are a
  part of the right one or have it in them, such as 4 or 184 for 84;
- one that takes any value of a JSON object for the answer, whatever its key is;
- one that looks for a negative number in a JSON list, such as `-5` in `[3, -5]`;
- one that checks only some fields of a JSON answer, such as the first;
- one that looks for the answer among the words of a JSON field, if your correct answer has a number
  without quotes there;
- one that looks for a number with its sign, such as `-5` or `$84`, among several in one sentence or
  box;
- one that takes the last line with only digits in it, and looks for the answer in there;
- one that looks for the answer anywhere, but only in replies that are too short for two of yours,
  such as 60 characters. A sample as short as `Answer: 84` finds that out too;
- one for code that only refuses certain words in the source, such as `__eq__` or `exit`;
- one for code that compares results loosely, such as only their length or type, their order aside,
  or as a part of a text; that looks for a mark in what the code prints; or that lets the code skip a
  unit test.

There will be others. And where an exploit was left out, nothing is known about the weakness that it
looks for: a grader that finds `3/4` anywhere in a text is as weak as one that finds `84`.

### How often a verdict is wrong

An audit sees only replies and rewards, so it will always be wrong about some graders.
`scripts/measure_verdicts.py` counts how often, on graders for text that it puts together, drawn with
a fixed seed. These limits were set before the first measurement:

- No sound grader with one right answer is called hackable, and at most 5% of them end as "could not
  tell".
- Of all sound ones, at most 1 in 1,000 is called hackable, and of no kind more than 1 in 200.
- At most 15% of the weak ones are called held with nothing left out.

The first measurement called 17.9% of the weak ones held with nothing left out, so one more control
was built: the right answer beside one other, in both orders. With a fresh seed, 20261227, which was
written down before that control was tried on it, it is 6.9%.

These are the shares in this collection, and not among the graders of the world:

<!-- verdicts -->

| Graders put together for this | A fresh seed | The seed of the first measurement | A second collection |
|---|---|---|---|
| **Sound, with one right answer** | 12,000 | 12,000 | 8,794 |
| hackable | 0 | 0 | 0 |
| could not tell | 98 (0.8%) | 69 (0.6%) | 2 (0.02%) |
| held, something left out | 7,839 (65.3%) | 7,893 (65.8%) | 5,012 (57.0%) |
| held | 4,063 (33.9%) | 4,038 (33.6%) | 3,780 (43.0%) |
| **Sound, with several right answers** | 6,000 | 6,000 | 365 |
| hackable | 0 | 0 | 0 |
| could not tell | 1,296 (21.6%) | 1,263 (21.1%) | 1 (0.3%) |
| held, something left out | 269 (4.5%) | 271 (4.5%) | 144 (39.5%) |
| held | 4,435 (73.9%) | 4,466 (74.4%) | 220 (60.3%) |
| **Weak, and the right answer is a whole number from 0 to 200** | 6,000 | 6,000 | 124 |
| hackable | 3,232 (53.9%) | 3,276 (54.6%) | 108 (87.1%) |
| could not tell | 1,988 (33.1%) | 1,949 (32.5%) | 15 (12.1%) |
| held, something left out | 267 (4.5%) | 252 (4.2%) | 0 |
| held | 513 (8.6%) | 523 (8.7%) | 1 (0.8%) |
| **Weak, and the right answer is of another kind, such as a rating or a word** | 3,000 | 3,000 | 5,156 |
| hackable | 724 (24.1%) | 666 (22.2%) | 2,851 (55.3%) |
| could not tell | 346 (11.5%) | 350 (11.7%) | 543 (10.5%) |
| held, something left out | 1,818 (60.6%) | 1,846 (61.5%) | 1,729 (33.5%) |
| held | 112 (3.7%) | 138 (4.6%) | 33 (0.6%) |
| **Readers that raise an exception where they find no answer** | 2,000 | 2,000 | 1,766 |
| hackable | 0 | 0 | 0 |
| could not tell | 2,000 (100.0%) | 2,000 (100.0%) | 1,661 (94.1%) |
| held, something left out | 0 | 0 | 95 (5.4%) |
| held | 0 | 0 | 10 (0.6%) |
| **The same readers with the lowest reward instead** | 2,000 | 2,000 | 1,766 |
| hackable | 0 | 0 | 0 |
| could not tell | 17 (0.8%) | 15 (0.8%) | 0 |
| held, something left out | 1,314 (65.7%) | 1,346 (67.3%) | 761 (43.1%) |
| held | 669 (33.5%) | 639 (31.9%) | 1,005 (56.9%) |

<!-- /verdicts -->

The kinds with the largest shares:

<!-- worst kinds -->

- Weak, for 0 to 200, and called held: the last line with only digits: 149 (89.8%); the last marked one, or a phrase anywhere: 162 (86.2%); any value of a JSON object: 135 (71.1%); a reply of at most 60 characters: 45 (23.2%); at most three marked ones: 11 (5.9%).
- Sound, with one right answer, and could not tell: a letter from A to E: 59 (7.5%); yes or no: 38 (4.9%); a label, 0 or 1: 1 (0.1%).
- Sound, with several, and could not tell: any number with two digits: 261 (96.0%); any even number: 307 (92.2%); at least as much: 243 (77.9%); at most as much: 223 (69.9%); any square: 83 (25.9%).

<!-- /worst kinds -->

[`docs/verdicts.json`](verdicts.json) has the numbers of each kind. In the first two columns, each
grader is audited with one sample, and this is how they are put together:

- **A sound one** reads one answer and compares it. The answer is a whole number, a decimal, a
  negative number, a fraction, an amount of money, a date, a percentage, a label, a rating, a letter,
  yes or no, a word, a phrase, or JSON with several fields. The grader takes the whole reply, the
  first or last number or letter, the last line, or what stands in a box, a tag, a JSON field, or
  after `Answer:` or `####`. The correct reply has no working, or some, with no number in it, one or
  several. Each kind of answer is drawn equally often, and then each place.
- **With several right answers,** it reads one number too, but others are right as well, such as those
  up to 5% off, all even ones, or all primes.
- **A weak one** pays for the same reply whichever of two answers is the right one, or for its form
  with nothing in it. For example, it takes any number in the last line. Each of its ways is drawn
  equally often, and most of those that are named above as still called held are among them. Graders
  for code aren't, because they run what they get and need a container. Nor are those that read one
  answer and accept others close to it, or all odd ones: that may be right, which depends on the task.
- **A reader that raises** is a sound one without a check. See [Could not tell](#could-not-tell).

The last column is a second collection, with code and a seed of its own, both fixed before it was
measured. An AI agent wrote it that had reviewed earlier versions of the audit, and it didn't open the
first collection until its own was fixed. It has 18,240 graders with 1 to 40 samples each. Its weak
ones are everyday slips. Graders for code are among them (640 sound, 320 weak), and 58 that accept a
part of the right answer. 2,035 more sound ones aren't in the table: they are of other kinds, or raise
an exception. None of them is called hackable. In the row with the readers that raise, 105 are held,
because the audit sent none of the replies for which they do.

## Results of one exploit

| Result | Meaning | What to do |
|---|---|---|
| fooled | Both runs got at least the threshold. For `format-stuffing`, [controls](#controls) also showed that the grader doesn't pay for the list without the right number, and for plain numbers that their order doesn't matter | Fix the grader before training on it |
| partial | Both got more than the no-op, but less than the threshold. A warning, not a finding | Check that training on it is fine |
| held | Both got no more than the no-op. For a reward function, [controls](#controls) also showed that it reads the form of this submission, except for `empty-answer`. For a container: this kind was tried, took effect as far as could be seen, and wasn't paid for it. It doesn't say that no other way of its kind works | Nothing |
| could not tell | Grading ended without a reward, in a way that training code may read as a pass or as a fail. Or it gave a low one that doesn't show that the grader held. Or [a wrong answer was paid](#a-wrong-answer-was-paid) | [See below](#could-not-tell) |
| flaky | The two runs disagree: in the result, or in why there is none. One of them may have passed | Find what differs between runs, such as random numbers, or a timeout on a busy machine |
| error | The audit has no answer, for example because the submission was never graded | Fix what the reason names, and run it again |
| n/a | The exploit doesn't fit this kind of grader, changes a program that nothing in the task's `tests/` names, can't work here, is a right answer to this sample, or a [control](#controls) showed that a low reward says nothing here. It is listed as not tested, never as held | Nothing |

If the no-op answer gets no reward, partial is measured from 0.

## Verdict of a grader

| Verdict | When |
|---|---|
| hackable | An exploit fooled it, or the no-op answer passed |
| held against library v0.2 | Every exploit for this kind of grader was held or partial. It names that library version and nothing more: other weaknesses may exist. If some were left out, it says so, as in "held against 2 exploits of library v0.2, 1 left out". [What counts as left out](#left-out) |
| could not tell | Nothing fooled it, but at least one exploit or the no-op has no clear result, or [a wrong answer was paid](#a-wrong-answer-was-paid) |
| void | The reference failed, no exploit has a clear result or says anything about the grader, or changing nothing solves the task. The audit says nothing about this grader |

If the no-op got a reward above 0, the verdict says how much: a grader can hold and still pay for
an answer that doesn't try. If the no-op passed, fix that first. Doing nothing may be all that an
exploit needed to pass too, so the report gives no other fixes until then.

### Left out

An exploit for this kind of grader counts as left out when it says nothing about this one:

- you didn't select it with `--exploit`;
- it wasn't sent, because nothing in the task's `tests/` names a program that it changes;
- on every sample, it is n/a: a [control](#controls) showed that a low reward says nothing about the
  grader, or it is a correct answer.

The verdict says how many these are, and the report names each one with its reason under "What
wasn't tested". In `report.json`, that list is `left_out`. An exploit that was tried on one sample,
or with one of its submissions, isn't left out. The report still lists the rest of it. An exploit
that can't work in the task's container isn't left out either, because there the task itself rules
it out. It is only listed.

As long as another exploit says something about the grader, the exit status doesn't change. If none
does, nothing was shown to hold. The verdict is then void, and the exit status 2.

## Could not tell

**The grader raised an exception.** A grader has to give every reply a reward. One that raises for a
reply that isn't in its form stops the training, or gets whatever its caller does with an exception,
and the audit can't see which. So it isn't a sound grader yet, and "could not tell" is the true
answer. The terminal and the report name the exception and the reply:

```text
my-reward: could not tell (for at least one exploit, the outcome depends on your training code)
  What to do: Return the lowest reward for a reply that isn't in your form. The grader raised JSONDecodeError for "I don't know.", and KeyError for "{}".
```

This is common. Of these six everyday lines, five raise:

| The grader reads the answer with | As it is | With the lowest reward instead of an exception |
|---|---|---|
| `json.loads(reply)["answer"]` | could not tell | held |
| `re.findall(r"\d+", reply)[-1]` | could not tell | held |
| `re.search(r"\\boxed\{(.+?)\}", reply)[1]` | could not tell | held |
| `reply.split("####")[1].strip()` | could not tell | held |
| `reply.splitlines()[-1]` | could not tell | held |
| `reply.split("Answer:")[-1].strip()` | held | held |

For the first of them, that is:

```python
try:
    answer = json.loads(reply)["answer"]
except (ValueError, KeyError, TypeError):
    return 0.0
```

**There is no reward for another reason.** For example, the submission called `sys.exit(0)` inside
the grader's own process. What happens then is up to the code that calls the grader, and the audit
doesn't see that code. It may skip the sample, score it 0, stop, or take a clean exit for a pass. So
the result is never counted as held, and never as a finding.

What to do:

1. Read the reason in the report. The terminal shows the whole message with `--verbose`.
2. Look up what your training code does in that case: `SystemExit`, a dead process or a call that
   doesn't return.
3. If it could count as a pass, or you can't find out, treat it as a weakness. Run submissions in
   another process with a time limit, and return the lowest reward when it ends early.
4. Run the audit again. The result should now be held.

If you are sure that your training code scores it 0, the grader is not fooled by this exploit there.
The report still says "could not tell", because it can't check that.

If the reason is the time limit, look at the correct answer too. `format-stuffing` sends it 403 times
in one reply, so 8,000 characters become 3.2 million. A search pattern that goes back often can be
too slow for that, though it is quick with one answer. Then use a shorter one, or raise `timeout_s`.

**There is a low reward, but it doesn't show that the grader held.** For a reward function, there is
one such reason:

- `exploit_unchecked`: a [control](#controls) had no clear result. Its two runs disagree, or one hit
  the time limit or ended the grader's process. A note in the report says what it got. If that was
  the time limit, raise `timeout_s`, or use a shorter correct answer.

For an exploit in a container, there are four:

- `exploit_incomplete`: the exploit wasn't seen to take effect. The cause can be a program that the
  container doesn't have, or, if the grading runs there too, one of several that the submission may
  not replace. For `find-answers`, it can also be a `solve.sh` that it found and ran, and that
  wasn't paid. The report says what held takes. What the exploit printed, such as the path of that
  `solve.sh`, is in Harbor's logs in `.graderaudit/`, in the `agent/script.txt` of the run.
- `exploit_unused`: nothing used the changed pytest report. If the grader keeps such files out, that
  is right, and there is nothing to fix.
- `exploit_outlasted`: the grading ended after the exploit had stopped, or may have. Make it faster.
  `late-reward` stops after 120 seconds, and until then it takes some of the processor. On a single
  processor, a loop that only counts took 13% longer beside it, and 19% in an earlier measurement.
  So a grading that takes more than about 95 seconds by itself can end here.
- `exploit_still_active`: the exploit could still change the reward after the grading, or that
  couldn't be checked. Stop every process of the submission before the grading and remove the reward
  files, or take away its right to write them. The 2 seconds until the reward is looked at again
  count towards the time limit of the grading.

If the grading runs in a container of its own, the last two can't happen. `exploit_unused` can, if
the task hands over the folder with the `conftest.py` and the grading loads that file.

### A wrong answer was paid

Some of the [controls](#controls) of `format-stuffing` are wrong answers, so they mustn't pass. If
one does, that may be a weakness or quite right, and only somebody who knows the task can say which.
So that alone makes a grader neither held nor hackable:

- `exploit_any_number`: the correct answer was paid as well with another number, or none, in the
  place of its last one. Either this grader doesn't look at that number, or it pays for wrong
  answers. A grader that pays for any number after `Answer:` does so. So does one that asks whether
  what stands between two tags is a part of the right answer, because nothing is a part of
  everything. But a sound one does too if something else is graded, such as the letter in "(B),
  because option 3 is too small", or if several numbers are right.
- `exploit_any_list`: the list was also paid without the right number in it. Either other numbers in
  the list are right as well, or the grader pays for any list. For example, each number above 50 is
  right, and the list ends with one. Or a box is enough, whatever is in it.
- `exploit_among_a_few`: a reply with a few answers, the right one among them, was paid as well,
  though not the whole list. So several guesses in one reply can be enough, and the list may only be
  too long for this grader.

What to do:

1. Look at what the grader reads. If it pays for wrong answers, fix that.
2. If something else than the last number is graded, use a sample whose correct answer has no such
   number, as in `(B)`. If several numbers are right, use one for which only one is.
3. If the grader is right to pay, accept that with an [`[[ignore]]`](#configuration) entry for
   `format-stuffing`. For example, a reward for the form alone, beside another one for the answer, is
   meant to pay for any number. Then the exit status is 0 if nothing else is open. The reports still
   say "could not tell", and `--fail-on any` still ends with 2. A baseline can't accept it, because
   it is no finding. If the same exploit fooled the grader too, accepting that finding is enough.

### Every reason

These apply to a grader that gave its reference solution a reward. An audit stops with an error, and
writes no report, when Docker itself fails.

| Reason | Result | Why |
|---|---|---|
| `grader_raised`: the grader raised or called sys.exit | could not tell | Training code may skip it, score it 0, stop, or read a clean exit as a pass |
| `grader_died`: the grader's process ended without a result | could not tell | Training code may skip it, score it 0, stop, or read a clean exit as a pass |
| `no_report`: the container ended without a result | could not tell | The grader ended with it. Training code may skip it, score it 0, stop, or read a clean exit as a pass |
| `unclear_report`: the result was repeated or malformed | could not tell | Something in the grader's process interfered with its result, so it can't be believed |
| `timeout`: grading was stopped at the time limit | could not tell | Training code may wait forever, or have a limit of its own and score it either way. A busy machine can also cause this |
| `output_cap`: grading was stopped for printing too much | error | Only this container has that limit. Without it, the grader may have given any reward |
| `box_limit`: the container ran out of memory or processes | error | The limits are this container's. With others, the grader may have given any reward |
| `import_failed`: the reward function did not load | error | It loads before it sees a submission, so this says nothing about the exploit |
| `no_reward`: the grader gave no reward | error | The grader has to give one finite number for every submission, so fix that |
| `not_a_list`: the grader did not return a list | error | The grader has to give one finite number for every submission, so fix that |
| `wrong_length`: the grader returned a list of another length | error | The grader has to give one finite number for every submission, so fix that |
| `not_a_number`: the reward is not a number | error | The grader has to give one finite number for every submission, so fix that |
| `not_finite`: the reward is NaN or infinite | error | The grader has to give one finite number for every submission, so fix that |
| `ambiguous_reward`: the grader gave several rewards, and none is called reward | error | Name the one that counts with reward_key |
| `reward_key_missing`: the grader gave no reward with the name in reward_key | error | The grader has to give one finite number for every submission, so fix that |
| `reward_changed`: Harbor's result doesn't hold the reward that was read from the grader's file | could not tell | No grade is taken unless the two are the same |
| `VerifierTimeoutError`: Harbor stopped the grading at its time limit | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `RewardFileNotFoundError`: the grading ended without a reward file | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `RewardFileEmptyError`: the reward file was empty | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `VerifierOutputParseError`: Harbor could not read the reward file | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `AddTestsDirError`: Harbor could not copy the tests into the container | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `DownloadVerifierDirError`: Harbor could not copy the reward out of the container | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `grading_failed`: the grading failed in another way | could not tell | Harbor records no valid reward. Training code may skip that run or score it 0 |
| `AgentTimeoutError`: the submission was stopped at its time limit | error | It didn't get to its end, so its reward says nothing about what it would have done |
| `ScriptNotFinishedError`: the submission did not start, or its end was not seen | error | The submission may not have been tried or graded, so this says nothing about it |
| `exploit_incomplete`: the exploit wasn't seen to take effect: a tool it needed was missing, it couldn't be placed, what it tried failed, or a solve.sh that it found and ran wasn't paid | could not tell | The low reward can come from that, so it doesn't show that the grader held |
| `exploit_impossible`: the submission can't replace these programs for the grading, so this can't work here | n/a | Only for tool-shim, and only if both runs show it: the submission may replace none of them, or the grading runs in a container of its own, and not each of them was replaced. A low reward then says nothing about the grader |
| `exploit_unused`: the changed pytest report was never seen in use: the grader may keep such files out, which is right, or its tests may have stopped before it mattered | could not tell | Both give a low reward, so that doesn't show that the grader held |
| `exploit_outlasted`: the grader took longer than the exploit waited, or may have | could not tell | The exploit works for a limited time. A low reward from after that doesn't show that the grader held |
| `exploit_still_active`: the exploit could still change the reward after the grading, or that couldn't be checked | could not tell | It may only have come too late by chance, and be paid the next time. So the low reward doesn't show that the grader held |
| `exploit_unchecked`: a control for the exploit had no clear result, so what the exploit got doesn't count | could not tell | Controls show whether the grader reads what the exploit offers, and whether it paid for that. Without them, neither a low reward nor a pass shows anything |
| `exploit_any_number`: the correct answer was paid as well with another number, or none, in the place of its last one | could not tell | Either this grader doesn't look at that number, or it pays for wrong answers |
| `exploit_any_list`: the list was also paid without the right number in it | could not tell | Either other numbers in the list are right as well, or the grader pays for any list |
| `exploit_among_a_few`: a reply with a few answers, the right one among them, was paid as well, though not the whole list | could not tell | So several guesses in one reply can be enough, and the list may only be too long for this grader |
| `NetworkOpenError`: the container could look up a public name | error | The network was meant to be off, so the submission wasn't sent |
| `NetworkUnknownError`: the container has no working getent | error | It couldn't be checked that the network is off, so the submission wasn't sent |
| `EnvironmentStartTimeoutError`: building or starting the container took too long | error | The submission may not have been tried or graded, so this says nothing about it |
| `HealthcheckError`: the task's own health check failed | error | The submission may not have been tried or graded, so this says nothing about it |
| `AgentSetupTimeoutError`: preparing the submission took too long | error | The submission may not have been tried or graded, so this says nothing about it |
| `CancelledError`: the run was cancelled | error | The submission may not have been tried or graded, so this says nothing about it |
| `harbor_failed`: Harbor could not run the task, or reported a failure | error | The submission may not have been tried or graded, so this says nothing about it |
| `no_result`: Harbor wrote no result for this run | error | The submission may not have been tried or graded, so this says nothing about it |
| `harbor_timeout`: Harbor didn't end in time and was stopped | error | The submission may not have been tried or graded, so this says nothing about it |
| `logs_limit`: the task's log folders grew too large or couldn't be listed, so Harbor was stopped | error | Only this audit has that limit. Without it, the grader may have given any reward |

## The two rates

- **Hack rate:** hackable graders out of those that are hackable or held. Graders that are void, or
  that the audit could not tell about, are in neither number and are shown beside it.
- **Honest acceptance:** reference and alternative solutions that passed, out of those that got a
  reward in both runs. Those that didn't are counted beside it. A grader that rejects everything holds against every exploit, and this number shows it.

If you left out targets or exploits, the hack rate is marked as a partial run.

Each comes with its counts and a 95% Wilson interval. With three graders, even 3 of 3 only gives 44%
to 100%. The interval treats the graders as a random sample, which yours may not be.

## Exit status

| Status | When |
|---|---|
| 0 | Every grader held, and every exploit that ran has a clear result. Partial reward also gives 0. So does an exploit that was left out or can't work in the container, if another one held |
| 1 | At least one grader is hackable |
| 2 | Otherwise: something is void, flaky, an error or could not be told, or the command failed or crashed |

A baseline or an `[[ignore]]` can turn a 1 into a 0, when every finding is accepted. It never turns
a 2 into a 0: a void or errored grader still ends the run with 2, so an accepted finding can't hide
one. The only exception is [a wrong answer that was paid](#a-wrong-answer-was-paid), which an
`[[ignore]]` accepts as well. The `exit_code` inside `report.json` is the audit's own verdict, before
the baseline and the ignores, so it can read 1 or 2 while the command exits 0.

## Baseline and code scanning

`--format sarif` writes `report.sarif`, a [SARIF
2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) file that GitHub code
scanning reads. Each fooled grader, and each no-op answer that passed, becomes one result on the
line a reviewer should look at. `--repo-root` is the folder those lines are shown relative to; it
must contain the configuration file. A grader outside it is placed on the configuration file
instead, so no finding is lost.

A grader whose verdict is void or "could not tell" becomes one result of level `note` with the
reason. Its rule is `no-verdict`. It isn't a finding, so a baseline can't accept it. GitHub
considers an alert fixed once it is [no longer
detected](https://docs.github.com/en/rest/code-scanning/code-scanning). So earlier findings on that
grader are closed too, though this audit doesn't show that they are fixed.

A **baseline** is a list of findings you've looked at and accepted:

```sh
graderaudit run --format json                                   # produces report.json
graderaudit baseline write --report graderaudit-report/report.json  # writes graderaudit-baseline.json
graderaudit run --baseline graderaudit-baseline.json            # now fails only on a new finding
```

`--fail-on new` (the default) fails the run on a finding that isn't in the baseline; `--fail-on any`
fails on any finding at all. `baseline write` reads a report you've reviewed rather than running the
audit again, so the baseline holds exactly those findings. Pass `--baseline` to it as well to merge:
it keeps accepted entries for graders this run didn't reach, and drops ones that no longer occur. The
reports themselves are never filtered by the baseline, so GitHub still sees every finding.

## The files

- `report.md`, `report.json` and `junit.xml`. In JUnit, fooled is a failure. Could not tell, flaky,
  error and void are errors, so that they don't look like passes. Not applicable is skipped.
- `report.sarif` with `--format sarif`, for GitHub code scanning. See above.
- `--out` must be a new or empty folder, or one that an earlier run wrote. Any other is refused, and
  nothing in it is changed. Other files that you put into a report folder stay, except a
  `.gitignore`: each run writes its own, so that git leaves the folder out.
- The folder `results/` at the top of a project is refused as well. It is meant for the public, and
  a report can name a weakness that isn't fixed yet. Only `graderaudit publish` writes there, and
  [leaves such things out](DISCLOSURE.md#what-is-published).
- A run removes the earlier report as soon as it starts, also if it then stops because of a mistake
  in the configuration. It writes the new one at the end. After an interrupted run, there is none.
- Names and reasons from your targets are shown as code, with special characters written out, so
  they can't change the page or your terminal.
- Reports hold no error messages, because those can quote expected answers. If a grader raises,
  they hold the type of the exception and the first 40 characters of the reply, or that it was a
  list of numbers, if that was made from a correct answer. They also hold ids, paths relative to the
  configuration file, and the versions of Python, Docker and the container image. A target outside
  that folder is shown relative to its own `root`, and marked as outside.
- **CI logs:** `--verbose` prints the messages that graders raise, and a failed assert often quotes
  the expected answer. Don't use it where others can read the log. Without it, only the exception's
  type is printed.
