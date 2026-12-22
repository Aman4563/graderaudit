import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test, type Page, type Worker as PageWorker } from "@playwright/test";
import type { Op, Result, Verdict } from "../src/run";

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

/**
 * Serves a script of ours as the solve worker, so that the page's own checks are tested even for
 * messages that Python couldn't send. The script has `id` and `send`. Other requests are unchanged.
 */
async function replaceSolver(page: Page, script: string): Promise<void> {
  await page.route(/\/assets\/py\.worker-[^?]*$/, async (route) => {
    const headers = (await route.fetch()).headers();
    delete headers["content-length"];
    delete headers["content-encoding"];
    const body = `self.onmessage = async ({ data }) => {
      if (data.op !== "solve") {
        await import(self.location.pathname + "?real");
        return self.onmessage({ data });
      }
      const id = data.id;
      const send = (message) => self.postMessage(message);
      ${script}
    };`;
    await route.fulfill({ headers, body });
  });
}

/** A real worker that has removed its interfaces but holds no Python, because it got no files. */
async function idleWorker(page: Page): Promise<PageWorker> {
  const script = page.waitForRequest(/\/assets\/py\.worker-/);
  await probe(page, "def find(): return None");
  const url = (await script).url();
  const started = page.waitForEvent("worker");
  const reply = await page.evaluate(
    (url) =>
      new Promise((resolve) => {
        const worker = new Worker(url, { type: "module" });
        Object.assign(window, { idle: worker });
        worker.onmessage = ({ data }) => resolve(data);
        worker.postMessage({ id: "idle", op: "solve", payload: "", files: {} });
      }),
    url,
  );
  expect(reply).toMatchObject({ ok: false, error: expect.stringContaining("was not passed") });
  return started;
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
  await expect(probe(page, "def find(): return 'x' * 2_000_000")).rejects.toThrow("the reply is not usable");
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
    const worker = await idleWorker(page);
    const outcome = await worker.evaluate(
      (url) =>
        fetch(url).then(
          () => "reached",
          () => "blocked",
        ),
      url,
    );
    expect(outcome).toBe("blocked");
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
  const worker = await idleWorker(page);
  const outcomes = await worker.evaluate(async () => {
    const url = `${location.origin}/core.zip`;
    const fetched = await fetch(url).then(
      () => "reached",
      () => "blocked",
    );
    try {
      const request = new XMLHttpRequest();
      request.open("GET", url, false);
      request.send();
      return [fetched, "reached"];
    } catch {
      return [fetched, "blocked"];
    }
  });
  expect(outcomes).toEqual(["blocked", "blocked"]);
});

test("workers cannot reach storage, channels or other workers", async ({ page }) => {
  const worker = await idleWorker(page);
  const found = await worker.evaluate(() => {
    const pattern = /storage|cache|indexeddb|filesystem|cookie|locks|serviceworker/i;
    const names: string[] = [];
    for (const start of [globalThis, navigator]) {
      for (let object: object | null = start; object; object = Object.getPrototypeOf(object)) {
        for (const key of Reflect.ownKeys(object)) {
          if (typeof key !== "string") continue;
          // Capitalised names are interfaces, which are no use without an instance.
          const usable = pattern.test(key) && !/^[A-Z]/.test(key);
          if (usable || ["Worker", "SharedWorker", "BroadcastChannel"].includes(key)) names.push(key);
        }
      }
    }
    return names;
  });
  expect(found).toEqual([]);
});

test("Python gets none of the browser's interfaces", async ({ page }) => {
  const source = `
import js

NAMES = ["fetch", "postMessage", "XMLHttpRequest", "self", "globalThis", "navigator", "Object"]

def find():
    return [name for name in NAMES if hasattr(js, name)]
`;
  expect(await probe(page, source)).toEqual([]);
});

test("every worker is ended", async ({ page }) => {
  let started = 0;
  page.on("worker", () => (started += 1));
  expect(await probe(page, "def find(): return 1")).toBe(1);
  await expect(probe(page, "import os\nos._exit(0)")).rejects.toThrow();
  expect(started).toBe(2);
  await expect.poll(() => page.workers().length).toBe(0);
});

test("a reply needs the request's id", async ({ page }) => {
  await replaceSolver(
    page,
    `send({ id: "other", ok: true, value: "forged" });
     send({ ok: true, value: "forged" });
     send(null);
     send({ id, ok: true, value: "own" });`,
  );
  expect((await run(page, "solve", "")).value).toBe("own");
});

test("repeated ready messages do not extend the time limit", async ({ page }) => {
  await replaceSolver(page, `send({ id, ready: true }); setInterval(() => send({ id, ready: true }), 500);`);
  const started = Date.now();
  await expect(
    Promise.race([
      run(page, "solve", ""),
      new Promise((resolve) => setTimeout(() => resolve("still running"), 20_000)),
    ]),
  ).rejects.toThrow("run time limit reached");
  expect(Date.now() - started).toBeGreaterThan(9_900);
});

test("replies are checked and cut to size", async ({ page }) => {
  const failure = (script: string) =>
    test.step(script, async () => {
      await page.unrouteAll();
      await replaceSolver(page, script);
      return page.evaluate(() =>
        window.graderaudit.run("solve", "").then(
          () => "accepted",
          (error: Error) => error.message,
        ),
      );
    });
  const long = await failure(`send({ id, ok: false, error: "x".repeat(50_000_000) })`);
  expect(long).toBe("x".repeat(2_000));
  expect(await failure(`send({ id, ok: false, error: { toString: 1 } })`)).toBe("the worker failed");
  for (const value of ["1", "null", "{ reward: 1 }", `"x".repeat(2 ** 20 + 1)`]) {
    expect(await failure(`send({ id, ok: true, value: ${value} })`)).toBe("the reply is not usable");
  }
});

test("licence notices are published", async ({ request }) => {
  const notices = await (await request.get("/THIRD-PARTY-NOTICES.txt")).text();
  expect(notices).toContain("Mozilla Public License Version 2.0");
  expect(notices).toContain("https://github.com/pyodide/pyodide/tree/314.0.8");
  expect(notices).toContain("PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2");
});
