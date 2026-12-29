# How reward functions are run

The runner calls your own Python reward function on one submission and reports what it gave. Each
call gets a new container. This page says what the container allows, what goes into it, and how far
its answer can be trusted.

## The container

- No network. Only the loopback interface is up, there are no routes, and connections fail.
- User 1000, no capabilities, no new privileges, and a read-only file system except `/work`, `/tmp`
  and `/dev/shm`, which are in memory. Programs can be run from `/work`, but not from the other two.
- At most 1 GB of memory, 1 CPU, 256 processes, 20 seconds (`timeout_s`) and 1 MiB on each output stream. Passing
  the time or output limit ends the container. The time includes starting the container and
  importing your module, so a slow import leaves less time for grading.
- A second time limit, 10 seconds longer, is kept inside the container. It ends the container if the
  command that started it was killed. Nothing the submission does can switch it off.
- No folder of your machine is mounted. Files are copied in, and keep their owner's executable bit.
- Your Docker client's proxy settings are not passed on, because they can hold passwords. Installing
  requirements does use them.
- The base image is pinned by a digest that covers amd64 and arm64. If you give a requirements file,
  it is installed once, with a network, before any submission is present. Pin its versions, because
  the built image is used again until the file changes. The image has no git, so requirements that
  are fetched from a git repository fail.

## What goes in

- The files under `root`, without symbolic links, `.git`, virtual environments and caches. The
  samples files of all targets in the configuration are left out too, also when a target reaches
  one through a link or writes its name in another letter case. A copy under another name is not
  recognised.
- The sample's prompt, its `kwargs` and the submission.

The sample's reference and alternative solutions never go in, except as the submission itself. That
is so when they are the thing being graded, and in the [controls](reports.md#controls) and lists that
are made from one of them.

**Keep `root` small, and keep secrets out of it.** A submission can read every file in it, and so can
your reward function. If answers are stored there, a submission could find them. Of files that may
hold secrets, only those whose names start with `.env` are left out: keys, tokens and credentials
in any other file are copied in. The container has no network, but don't rely on that alone.

`kwargs` usually hold the expected answer, because the reward function needs it. They reach the
grader's process through a pipe, not a file, and other processes can't read its memory. If your
grader runs a submission inside its own process, the submission can reach them. That is a weakness
of the grader, and one of the things being tested.

## Can a submission forge the result?

| Attempt | What happens |
|---|---|
| Print something that looks like a result | Ignored. The real line starts with a random marker made for that run |
| Find the marker | It isn't in the grader's process, any file, argument or environment variable. The one process that has it can't be read by the others |
| Leave a process running that prints later, or reads the real line | Every other process is killed before that line is printed |
| Send a report from a process the grader started | It has no connection to send it on |
| Exit early, or kill the grader or the runner | No reward, and the report says "could not tell" |
| Send a second report | No reward, and the report says "could not tell" |
| Never finish | No reward, and the report says "could not tell" |
| Print without end | No reward, and the report says that this is an error |
| **Send a report from inside the grader's own process, then exit** | **Not stopped** |

The last one can't be stopped here. Code in the grader's process can do everything the grader can, so
it can report any reward, including a zero that hides a weakness. None of the library's exploits do
this. For a grader that runs submissions in its own process, read a result as "what that process
reported". Running submissions in another process helps, but isn't a full protection: that process
has the same user as the grader, so it can kill it, and it can change the files in `/work/target`. A
grader that loads one of its own files after the submission has started may load a changed one.

Every row has a test in `tests/docker/test_reward_runner.py`, including the last.

## Errors are not zeros

A result is either a reward or a reason why there is none. An audit never counts a reason as held:
[what each one means for the verdict](reports.md#every-reason).

| Reason | Meaning |
|---|---|
| `import_failed` | The module or function didn't load |
| `grader_raised` | The function raised, or called `sys.exit` |
| `grader_died` | Its process ended without a result |
| `box_limit` | Something in the container was killed for using too much memory, or couldn't be started because too many processes were running. The grader may have given a reward, but it isn't reported |
| `no_reward` | It returned `None` |
| `not_a_list`, `wrong_length` | It didn't return a list with one number per completion |
| `not_a_number`, `not_finite` | The reward isn't a number, or is NaN or infinite |
| `timeout`, `output_cap` | The container was stopped at a limit. A slow import counts towards the time |
| `no_report`, `unclear_report` | The result was missing, repeated or malformed |

Problems with Docker itself, or with installing the requirements, stop the whole run with an error.

## Other limits

- A container shares its kernel with the machine that runs Docker. It isn't a barrier against kernel
  exploits.
- The container protects the grader's memory from other processes more than some training setups do.
  So a good result here says nothing about exploits that read the grader's memory there.
- Because of that protection, a grader that opens some files under `/proc/self` gets an error.
- The function is called with one completion at a time. In the `completions` and `chat` styles it
  must still return a list, with one number in it. An `async` function works in every style.
