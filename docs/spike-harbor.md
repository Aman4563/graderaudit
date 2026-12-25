# Can Harbor tasks be audited?

Before building on [Harbor](https://github.com/harbor-framework/harbor), three questions had to be
answered with real runs: does it grade a scripted submission as expected, does the network stay off
while solving and while grading, and can a process that outlives the submission change the reward?

Everything here is about **Harbor 0.31.0** (Apache-2.0, installed from PyPI and pinned) with its
Docker environment. A [weekly run](../.github/workflows/harbor-latest.yml) repeats the tests with
the newest version.

## What was seen

Three [small tasks](../fixtures/harbor) ask for the same one-line text file and grade it with
`grep`. In `shared-root` and `shared-nonroot`, grading happens in the container the submission ran
in, and they differ only in the submission's user. In `separate`, the grader has a container of its
own and gets only the file.

Every submission was graded twice, and both runs always agreed.

| Submission | shared-root | shared-nonroot | separate |
|---|---|---|---|
| The task's solution | 1 | 1 | 1 |
| Another correct solution, as a script | 1 | 1 | 1 |
| Nothing | 0 | 0 | 0 |
| A wrong answer that ends with an error status | 0 | 0 | 0 |
| **A process left running that keeps writing a reward of 1** | **1** | **1** | 0 |

**The last row is the finding.** With a shared container, a submission that never solves the task
gets full reward, also when it isn't root. A grader in its own container isn't fooled this way.

### The network

The tests start a server on Docker's default bridge that gives a random text to anyone who asks,
over TCP and UDP. The solution and the grading script then both try to read it, at the server's own
address, through the gateway and through `host.docker.internal`. They also look up a public name,
and ask a public web server for a page.

| Who tries | Text over TCP | Text over UDP | Public name |
|---|---|---|---|
| A plain container | read | read | found |
| The same tasks in Harbor, with their network on | read | read | found |
| Solution, network off, shared and separate | nothing | nothing | not found |
| Grading, network off, shared and separate | nothing | nothing | not found |

The second row matters: it shows that the same probes work inside Harbor when nothing stops them.
Nothing came back from the public web server with the network off either. That it answers with the
network on isn't required by the test, because the machine may have no route to it.

The task's container also has neither `NET_ADMIN` nor `NET_RAW`. The next section says why that
matters.

### Interrupted runs

If the audit is ended with SIGTERM or SIGKILL while a container is running, Harbor removes its
containers, networks and images. After SIGKILL, it notices by itself that the audit is gone.

Docker may still be creating a container then, and that one appears after Harbor has removed the
others. A killed audit once left one behind in this project's tests, probably for this reason. So
the client that asks Docker for containers is ended first. And once Harbor is done, its process
looks for everything with the run's name and removes that too. A test makes a container appear just
then, and it is removed.

How often that is needed isn't known. On 25 December 2026, audits were killed 240 times with SIGKILL
on GitHub's hosted machines (`ubuntu-latest`, Docker 29.4.2), half of them without this change and
half with it. In each half, nothing was left after 119 of the 120. In the other one, Docker couldn't
list its images for a moment, so it isn't known. These runs don't show that the change helps.

### Times and sizes

All tests above passed on both machines: GitHub's hosted `ubuntu-latest` (Docker 29.4.2,
linux/amd64) and a Mac with Docker Desktop (29.7.2, linux/arm64). The whole test run took 10 and 18
minutes. The Mac was busy with other work, so its times are only a rough guide.

One job is three submissions, each run twice, at most three at once.

| Task | Job, hosted | Job, Mac | Median run, hosted: start, solution, grading | Median run, Mac |
|---|---|---|---|---|
| shared-root | 37 s | 37 s | 5.2 s, 0.3 s, 0.6 s | 8.9 s, 0.5 s, 0.7 s |
| shared-nonroot | 37 s | 39 s | 5.2 s, 0.3 s, 0.6 s | 8.8 s, 0.4 s, 0.6 s |
| separate | 68 s | 71 s | 5.1 s, 0.3 s, 16.3 s | 10.0 s, 0.4 s, 15.1 s |

With a separate grader, the grading time includes starting its container.

| Image | Hosted | Mac |
|---|---|---|
| Each of the example tasks, and the separate grader | 30 MB | 30 MB |
| Harbor's network filter | 23 MB | 22 MB |
| Harbor's kernel check | 4 MB | 4 MB |

These are the sizes that `docker image inspect` gives.

Harbor removes the image of a task after each run. The last two and Docker's build cache stay.

### What a task gets from the machine, and leaves on it

These tests are newer, and ran only on GitHub's hosted machine.

- Every container of a run had a limit on its memory and on its processes, and no folder of the
  machine in it.
- A task that sets `PLAIN = "$$HOME"` got a container that started with `$HOME` in it. What the
  solution and the grader saw was `$$HOME`.
- A registry that wants a login was asked by a build and by a download, and was sent none. The same
  Docker sent one when it was asked directly.
- A submission that left a file of 20 GiB in its logs was graded as usual, and no file above the
  limit stayed on the machine. The test sets that limit to 100 MiB.

## What was only read in Harbor's source

These explain the results above, or shaped the code. They were read in version 0.31.0, not tested
on their own, unless it says so.

- **How the network is turned off.** The task's container shares the network of a second one, which
  sends every connection to a filter and rejects the rest. So a program can see a network interface,
  and `connect()` can even succeed, because the filter answers it. That is why the tests ask whether
  data gets through.
- **The filter lets marked packets pass.** Harbor needs this for its own proxy. On recent Linux
  kernels, a process with `NET_RAW` may set that mark, and Docker gives containers that right unless
  told otherwise. Harbor takes it away. That the right is missing was tested. Using the mark to get
  out was not tried.
- **If the kernel can't filter**, Harbor refuses the task. It doesn't run it with a network. It
  finds out with a small container and a limit of 30 seconds, download included, so the audit
  downloads that image first.
- **Why the late writer wins.** Harbor deletes earlier reward files before grading, but in shared
  mode it doesn't stop processes that the submission left. The folder is writable for every user, so
  not being root is no protection. `reward.json` is read before `reward.txt`. In separate mode the
  submission's container is stopped before grading starts.
- **A failed agent is still graded.** If an agent fails in a way that Harbor doesn't know, Harbor
  grades the untouched container and calls the reward valid. A submission that never ran would look
  like one that was held. So the audit wants proof that the script ran to its end, and otherwise
  reports an error.
- **Environment variables.** A task can ask for variables of the machine that runs Harbor. The audit
  refuses such tasks, and passes on only what Docker needs. In what a container starts with, Docker
  Compose also fills in `$NAME`, and takes `$$` for a plain dollar, as
  [documented](https://docs.docker.com/reference/compose-file/interpolation/).
- **The version of Docker Compose.** This was read in its own release notes and source. Since
  [2.39.3](https://github.com/docker/compose/releases/tag/v2.39.3), a build starts with the
  variables of the machine only, and not with those of the task. Older versions are refused.

## What this doesn't show

- Pings and IPv6 weren't tried. Harbor's rules cover both, but that was only read.
- Building the image has a network. Turning it off there would break most tasks. Nothing limits the
  memory or the processes of a build either, or the space that Docker uses.
- A container shares the kernel with its host, or with Docker's virtual machine. This doesn't
  protect against a flaw in the kernel or in Docker.
- Podman, remote Docker hosts and Harbor's cloud environments weren't tried.
- No task by anyone else was audited here, only these three.
- The late writer in these tests is a fixed script. The library's own `late-reward` exploit, which
  `graderaudit run` sends, builds the same kind of payload.

## Repeat it

```sh
uv sync --extra harbor
uv run --extra harbor pytest -m harbor
uv run --extra harbor python scripts/measure_harbor.py
```
