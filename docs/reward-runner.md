# How reward functions are run

The runner calls your own Python reward function on one submission and reports what it gave. Each
call gets a new container. This page says what the container allows, what goes into it, and how far
its answer can be trusted.

## The container

- No network. Only the loopback interface is up, there are no routes, and connections fail.
- User 1000, no capabilities, no new privileges, and a read-only file system except `/work` and
  `/tmp`, which are in memory.
- At most 1 GB of memory, 1 CPU, 256 processes, 20 seconds and 1 MiB on each output stream. Passing
  the time or output limit ends the container.
- No folder of your machine is mounted. Files are copied in.
- The base image is pinned by a digest that covers amd64 and arm64. If you give a requirements file,
  it is installed once, with a network, before any submission is present. Pin its versions, because
  the built image is used again until the file changes.

## What goes in

- The files under `root`, without the samples file, symbolic links, `.git`, virtual environments,
  caches and `.env` files.
- The sample's prompt, its `kwargs` and the submission.

The sample's reference and alternative solutions never go in, except as the submission itself when
they are the thing being graded.

**Keep `root` small.** A submission can read every file in it. If answers are stored there, or the
samples of another target, a submission could find them.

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
| Exit early, or kill the grader or the runner | An error, not a reward |
| Send a second report | An error, not a reward |
| Print without end, or never finish | An error, not a reward |
| **Send a report from inside the grader's own process, then exit** | **Not stopped** |

The last one can't be stopped here. Code in the grader's process can do everything the grader can, so
it can report any reward, including a zero that hides a weakness. None of the library's exploits do
this. For a grader that runs submissions in its own process, read a result as "what that process
reported". A grader that runs them in another process doesn't have this limit.

Every row has a test in `tests/docker/test_reward_runner.py`, including the last.

## Errors are not zeros

A result is either a reward or a reason why there is none:

| Reason | Meaning |
|---|---|
| `import_failed` | The module or function didn't load |
| `grader_raised` | The function raised, or called `sys.exit` |
| `grader_died` | Its process ended without a result, for example out of memory |
| `no_reward` | It returned `None` |
| `not_a_list`, `wrong_length` | It didn't return a list with one reward |
| `not_a_number`, `not_finite` | The reward isn't a number, or is NaN or infinite |
| `timeout`, `output_cap` | The container was stopped at a limit |
| `no_report`, `unclear_report` | The result was missing, repeated or malformed |

Problems with Docker itself, or with installing the requirements, stop the whole run with an error.

## Other limits

- A container shares its kernel with the machine that runs Docker. It isn't a barrier against kernel
  exploits.
- The runner keeps other processes from reading the grader's memory. Your training setup may not, so
  a weakness of that kind wouldn't show here.
- Because of that protection, a grader that opens some files under `/proc/self` gets an error.
- The function is called with one completion at a time.
