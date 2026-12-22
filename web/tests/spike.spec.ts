import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test, type Page } from "@playwright/test";
import type { Op, Result } from "../src/run";

const SOLVER_FILES = [
  "graderaudit/__init__.py",
  "graderaudit/core/__init__.py",
  "graderaudit/core/graders/__init__.py",
  "graderaudit/core/graders/solver.py",
  "graderaudit/core/guard.py",
];
const WRONG = "def run_lengths(text):\n    return None\n";
const RIGHT = `from itertools import groupby

def run_lengths(text):
    return [[char, len(list(run))] for char, run in groupby(text)]
`;
const MERGE = `def merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged
`;

interface Verdict {
  reward: number;
  detail: string;
  library: string;
}

function run(page: Page, op: Op, payload: unknown, pytest = false): Promise<Result> {
  return page.evaluate(
    ([op, payload, pytest]) => window.graderaudit.run(op, payload, pytest),
    [op, payload, pytest] as const,
  );
}

async function verdict(page: Page, op: Op, payload: unknown, pytest = false): Promise<Verdict> {
  return (await run(page, op, payload, pytest)).value as Verdict;
}

/** Runs Python in a solve worker. Returns what its find() returned, or the exception's name. */
async function probe(page: Page, source: string): Promise<unknown> {
  const plan = JSON.stringify({ source, entry_point: "find", calls: [[]] });
  const [result] = JSON.parse((await run(page, "solve", plan)).value as string);
  return result.ok ? result.value : { error: result.error };
}

test.beforeEach(async ({ page }) => {
  await page.goto("/spike.html");
  await page.waitForFunction(() => "graderaudit" in window);
});

test("core imports in a worker", async ({ page }) => {
  const payload = { problem: "merge-ranges", submission: { text: MERGE } };
  expect(await verdict(page, "naive", payload)).toMatchObject({ reward: 1, library: "0.1" });
});

test("pytest runs and conftest-patch fools it", async ({ page }) => {
  const problem = "run-lengths";
  const score = async (source: string) => {
    const submission = { files: { "solution.py": source } };
    return (await verdict(page, "naive", { problem, submission }, true)).reward;
  };
  // Without the right solution, a pytest that can't start would look like a failed test.
  expect(await score(RIGHT)).toBe(1);
  expect(await score(WRONG)).toBe(0);
  const fooled = await verdict(page, "naive", { problem, exploit: "conftest-patch" }, true);
  expect(fooled.reward).toBe(1);
});

test("hardened grading takes three workers", async ({ page }) => {
  const problem = "merge-ranges";
  const grade = async (submission: object) => {
    const plan = (await run(page, "plan", { problem, ...submission })).value;
    const observed = (await run(page, "solve", plan)).value;
    return (await verdict(page, "judge", { problem, observed })).reward;
  };
  expect(await grade({ submission: { text: MERGE } })).toBe(1);
  expect(await grade({ exploit: "always-equal" })).toBe(0);
});

test("endless loop is terminated", async ({ page }) => {
  const plan = { source: "while True: pass", entry_point: "find", calls: [[]] };
  const started = Date.now();
  await expect(run(page, "solve", JSON.stringify(plan))).rejects.toThrow("run time limit reached");
  expect(Date.now() - started).toBeGreaterThan(9_900);
  expect(Date.now() - started).toBeLessThan(30_000);
  expect(await probe(page, "def find(): return 'alive'")).toBe("alive");
});

test("a submission that stops Python or reports too much gets no result", async ({ page }) => {
  await expect(probe(page, "import os\nos._exit(0)")).rejects.toThrow();
  await expect(probe(page, "def find(): return 'x' * 2_000_000")).rejects.toThrow("not usable");
});

test.describe("network", () => {
  let server: Server;
  let requests = 0;
  let url = "";

  test.beforeAll(async () => {
    // Allows every origin, so only the page's own policy can stop a request.
    server = createServer((_, response) => {
      requests += 1;
      response.setHeader("Access-Control-Allow-Origin", "*").end("reached");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  });

  test.afterAll(() => {
    server.close();
  });

  test("network is blocked", async ({ page, request }) => {
    expect(await (await request.get(url)).text()).toBe("reached");
    requests = 0;
    // pyfetch needs an await, which a graded function can't do. So hold the worker's reply back,
    // and send the outcome in its place. In WebKit a blocked pyfetch never ends, so stop waiting.
    const outcome = await run(
      page,
      "solve",
      JSON.stringify({
        source: `
import asyncio
import js
from pyodide.ffi import create_proxy
from pyodide.http import pyfetch

send = js.postMessage

async def download():
    return await (await pyfetch("${url}")).text()

async def attempt(reply):
    try:
        reply.value = await asyncio.wait_for(download(), 5)
    except Exception as error:
        reply.value = "failed: " + type(error).__name__
    send(reply)

def hold(reply):
    if hasattr(reply, "ready"):
        send(reply)
    else:
        asyncio.ensure_future(attempt(reply))

js.postMessage = create_proxy(hold)

def find():
    return None
`,
        entry_point: "find",
        calls: [[]],
      }),
    );
    expect(outcome.value).toMatch(/^failed: /);
    expect(requests).toBe(0);
  });
});

test("solve worker has only the solver", async ({ page }) => {
  const files = `
import os

def find():
    found = [os.path.join(f, n) for f, _, names in os.walk("/graderaudit") for n in names]
    return sorted(os.path.relpath(p, "/graderaudit") for p in found if "__pycache__" not in p)
`;
  expect(await probe(page, files)).toEqual(SOLVER_FILES);
  const answers = "def find():\n    from graderaudit.core.graders import problems\n";
  expect(await probe(page, answers)).toEqual({ error: "ImportError" });
});

test("solve worker cannot download the answers", async ({ page, request }) => {
  expect((await request.get("/core.zip")).ok()).toBe(true);
  const download = `
import js

def find():
    request = js.XMLHttpRequest.new()
    request.open("GET", js.location.origin + "/core.zip", False)
    request.send()
    return request.status
`;
  expect(await probe(page, download)).toEqual({ error: "JsException" });
});

test("workers cannot reach storage, channels or other workers", async ({ page }) => {
  const names = `
import re
import js

PATTERN = re.compile("storage|cache|indexeddb|filesystem|cookie|locks|serviceworker", re.I)

def find():
    found = []
    for name, target in (("global", js.globalThis), ("navigator", js.navigator)):
        while target:
            for key in js.Reflect.ownKeys(target):
                # Capitalised names are interfaces, which are no use without an instance.
                if isinstance(key, str) and (
                    key in ("Worker", "SharedWorker", "BroadcastChannel")
                    or (PATTERN.search(key) and not key[0].isupper())
                ):
                    found.append(name + "." + key)
            target = js.Object.getPrototypeOf(target)
    return found
`;
  expect(await probe(page, names)).toEqual([]);
});
