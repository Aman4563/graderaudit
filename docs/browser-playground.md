# How the browser playground works

The playground runs Python, both graders and the visitor's code in the
browser. This page says how the code is kept away from the answers, what that costs, and what it
can't stop. It also tests [a grader of your own](#your-own-grader).

Checked on 2026-12-22 with Pyodide 314.0.8 (Python 3.14.2) and pytest 9.0.2, in Chromium
161.0.8219.4, Firefox 162.0.1 and WebKit 27.2, as shipped with Playwright 1.66.1.

| Question | Answer in all three browsers |
|---|---|
| Does the core run in a web worker? | Yes, in a module worker |
| Does pytest run there? | Yes. A right solution passes, a wrong one fails, and `conftest-patch` makes a wrong one pass |
| Can an endless Python loop be stopped? | Yes. The page ends the worker 10 s after Python has loaded, and a new worker then answers. Loops inside one browser function are different: see [Limits](#limits) |
| Is the network blocked? | Yes. A server that allows every origin received no request |
| Can a submission reach the answers from the worker that runs it for the hardened grader? | Not in any way tested: importing them, downloading `core.zip`, or through shared storage |

The tests are in `web/tests/` and run in CI.

## Run it

Online: [graderaudit.vercel.app](https://graderaudit.vercel.app). Your code runs in your own browser
there too, and isn't sent anywhere. On your own computer, in a clone of this repository, with Node 26
or newer:

```sh
cd web && npm ci
npm run vendor && npm run build && npm run preview
```

## Isolation

Every request gets its own worker, which is ended after the reply, except for the Chromium case
under [Limits](#limits). The hardened grader uses three:
`plan`, `solve` and `judge`. The `solve` worker runs the submission and gets `solver.zip`, which has
no problems and no graders. The page treats its reply as untrusted text of limited size. The naive
grader's worker is ended before the first of these starts, so two runs of one submission can't
exchange anything while one of them has the answers in reach.

Workers follow the Content-Security-Policy on their own script, not the page's. The page's policy:

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self';
style-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none';
form-action 'none'
```

The worker script's policy:

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'none'; connect-src 'none'
```

- Pyodide didn't need `'unsafe-eval'` for any of this.
- With `connect-src 'self'` in the worker, a submission could download `core.zip` and read the
  answers. So the worker can't connect at all, and the page passes in the files it may use.
- Workers of one site share its storage and channels. A submission could save the answers while a
  naive grader runs it and read them in the `solve` worker. So each worker removes those interfaces
  before Python loads. The list is written by hand: a new browser interface has to be added to it.
- As a second barrier, Python's `js` module is empty in these workers. Pyodide's own objects are
  still within reach, so the first barrier has to hold by itself, and is tested by itself.
- Any host of these files has to send both policies. Without the header on the worker script, the
  worker has no policy.

## Your own grader

"Test your own grader" sends a pasted function the same replies as `graderaudit run` sends to a
reward function for text, and the same code decides on the verdict. A test runs two example graders
both ways and compares the verdicts. A second list shows which right answers in
[other everyday forms](reports.md#right-answers-in-other-forms) the function refuses.

It is one more kind of request, `audit`, in a worker of its own. That worker gets the core, the audit
of reward functions and pydantic, which is downloaded when someone first presses the button. The pasted
code is loaded anew for each call, and the 10 s limit is for all calls together. There is no container,
so the function runs in the same Python as the audit and could forge its own result. On this page
that would deceive only the person who pasted it. Don't test a grader here that you wouldn't run.

The page has one right reply and one expected value, which is a text. For several samples, further
arguments, packages, graders of code or Harbor tasks, [use the command line](use-it.md).

## Download size

`npm run measure` prints this table and the next one. What a visitor downloads depends on the
compression the host uses. The page's own scripts, styles and fonts add 0.29 MB
with gzip.

| Download | Raw MB | gzip MB | brotli MB |
|---|---|---|---|
| without pytest | 13.53 | 6.35 | 5.47 |
| pytest only | 1.73 | 1.70 | 1.68 |
| your own grader, on top | 1.91 | 1.85 | 1.83 |
| with pytest | 15.26 | 8.05 | 7.15 |

## Time

Median of 3 on an Apple M1 Pro, served from the same machine, so without real download time. Each
number includes one naive grading of a wrong solution. Cold starts with an empty browser cache. Warm
is a new worker on the same page. The last column is a whole hardened grading: three workers, one
after another. The page runs the naive grader first and then the hardened one, so a visitor waits for both.

| Browser | Cold | Warm | Cold, pytest | Warm, pytest | Hardened, warm |
|---|---|---|---|---|---|
| Chromium | 1.6 s | 1.1 s | 2.2 s | 1.8 s | 3.3 s |
| Firefox | 1.7 s | 1.3 s | 2.6 s | 2.1 s | 3.7 s |
| WebKit | 1.6 s | 1.0 s | 2.1 s | 1.6 s | 2.9 s |

## Limits

- In Chromium, ending a worker doesn't interrupt a loop inside one of the browser's own functions.
  An example is Python calling JavaScript's `indexOf` on an object that claims an enormous length.
  The page still reports the time limit, but one processor core stays busy, even after a reload.
  Closing the tab ends it.
- The browser's own cache outlives a worker. In theory, a submission that a naive grader runs could
  load some of this site's scripts, and in the `solve` worker the same submission could time those
  loads to read back what it learned. Nobody has shown this here, and no test covers it.
- Playwright's WebKit is close to Safari but isn't Safari. Neither Safari nor a phone was tested.
