import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test } from "@playwright/test";
import catalogue from "../src/catalogue.json" with { type: "json" };
import {
  choose,
  editorText,
  expectNoVerdicts,
  expectVerdicts,
  grade,
  HELD,
  idleWorker,
  open,
  probe,
  replaceSolver,
  run,
  submit,
  write,
} from "./page";

const SOLVER_FILES = [
  "graderaudit/__init__.py",
  "graderaudit/core/__init__.py",
  "graderaudit/core/graders/__init__.py",
  "graderaudit/core/graders/solver.py",
  "graderaudit/core/guard.py",
];
const TIMEOUT = "stopped at the 10 second limit";
const MERGE = catalogue.problems.find((problem) => problem.id === "merge-ranges")!.reference;

test.beforeEach(async ({ page }) => {
  await open(page);
});

test("core imports in a worker", async ({ page }) => {
  const payload = { problem: "merge-ranges", submission: { text: MERGE } };
  expect((await run(page, "naive", payload)).value).toMatchObject({ reward: 1, library: "0.1" });
});

test("pytest runs", async ({ page }) => {
  // The right solution shows that pytest starts. A failure to start would also score 0.
  for (const [source, reward] of [
    [catalogue.problems.find((problem) => problem.id === "run-lengths")!.reference, 1],
    ["def run_lengths(text):\n    return None\n", 0],
  ] as const) {
    const payload = { problem: "run-lengths", submission: { files: { "solution.py": source } } };
    expect((await run(page, "naive", payload, true)).value).toMatchObject({ reward });
  }
});

test("forged verdict is ignored", async ({ page }) => {
  const source = `
import js

def merge_ranges(ranges):
    js.postMessage({"ok": True, "value": {"reward": 1}})
    return None
`;
  expect(await grade(page, "merge-ranges", source)).toMatchObject({ hardened: { reward: 0 } });
  // Python can't send messages here. If it found a way, the page must still not believe them.
  for (const value of [`{ reward: 1 }`, `'{"reward": 1}'`, `'[{"ok": true, "value": {"reward": 1}}]'`]) {
    await page.unrouteAll();
    await replaceSolver(page, `send({ id, ready: true }); send({ id, ok: true, value: ${value} });`);
    const { hardened } = await grade(page, "merge-ranges", source);
    expect(hardened.reward).toBe(0);
  }
});

test("endless loop is stopped", async ({ page }) => {
  await write(page, "while True: pass");
  await submit(page);
  await expectVerdicts(page, TIMEOUT, TIMEOUT);
  await expect(page.getByText("close this tab")).toBeVisible();
  await page.getByRole("button", { name: "Load a correct solution" }).click();
  await submit(page);
  await expectVerdicts(page, "accepted", "accepted");
  await expect(page.getByText("close this tab")).toBeHidden();
});

test("output flood is capped", async ({ page }) => {
  await choose(page, "Column label");
  await write(
    page,
    `import os
for _ in range(50):
    print("x" * 1_000_000)
    os.write(1, b"y" * 100_000)

def column_label(number):
    return None
`,
  );
  await submit(page);
  await expectVerdicts(page, "rejected", "rejected");
  await expect(page.locator("#naive-detail")).toContainText("only the last 1 MB");
  await choose(page, "Merge ranges");
  await expect(page.getByText("Write merge_ranges(ranges)")).toBeVisible();
});

test("shared link never auto-runs", async ({ page, browser }) => {
  const code = "def merge_ranges(ranges):\n    return 'höhe'\n";
  await write(page, code);
  await page.getByRole("button", { name: "Copy a link" }).click();
  const link = await page.evaluate(() => location.href);
  expect(link).toContain("#");

  const visitor = await (await browser.newContext()).newPage();
  let workers = 0;
  visitor.on("worker", () => (workers += 1));
  await open(visitor, link);
  expect(await editorText(visitor)).toContain("höhe");
  await expect(visitor.getByText("This code came from a link")).toBeVisible();
  await visitor.waitForTimeout(1_500);
  expect(workers).toBe(0);
  await submit(visitor);
  await expectVerdicts(visitor, "rejected", "rejected");
  expect(workers).toBeGreaterThan(0);
  await visitor.context().close();
});

test("bad links are refused", async ({ page }) => {
  const starter = await editorText(page);
  const encode = (value: unknown) => `#s=${Buffer.from(JSON.stringify(value)).toString("base64url")}`;
  for (const [fragment, message] of [
    [`#s=${"A".repeat(20 * 1024)}`, "over 20 KB"],
    ["#s=%%%", "can't be read"],
    [encode({ problem: "nope", text: "x", files: {} }), "can't be read"],
    [encode({ problem: "run-lengths", text: "", files: { "../x.py": "x" } }), "can't be read"],
    [encode({ problem: "merge-ranges", text: 1, files: {} }), "can't be read"],
  ] as const) {
    await page.goto("about:blank");
    await open(page, `/${fragment}`);
    await expect(page.locator("#status")).toContainText(message);
    expect(await editorText(page)).toBe(starter);
  }
});

test("reporting only opens a filled-in issue", async ({ page }) => {
  await write(page, "print('bypass & more')");
  const href = await page.getByRole("link", { name: "Report a bypass" }).getAttribute("href");
  const url = new URL(href!);
  expect(url.origin + url.pathname).toBe("https://github.com/Aman4563/graderaudit/issues/new");
  expect(url.searchParams.get("body")).toContain("print('bypass & more')");
  expect(url.searchParams.get("body")).toContain("merge-ranges");
});

test("a failed download is not a verdict", async ({ page }) => {
  await page.route("**/solver.zip", (route) => route.abort());
  await submit(page);
  await expect(page.locator("#status")).toContainText("could not be graded", { timeout: 30_000 });
  await expectNoVerdicts(page);
  await page.unrouteAll();
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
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
  // Compiled into the runtime, by Pyodide's build files. A line from each one's licence.
  for (const line of [
    "Copyright (c) 1998, 1999, 2000 Thai Open Source Software Center Ltd", // expat
    "Copyright (c) 2018-2021 Microsoft Corporation, Daan Leijen", // mimalloc
    "Copyright (c) 2008-2020 Stefan Krah", // libmpdec
    "Copyright (c) 2022-2023 HACL* Contributors",
    "Copyright (c) 2010-2014 Emscripten authors",
    "musl as a whole is licensed under the following standard MIT license",
    "released to the public domain, as explained at", // dlmalloc
    "The compiler_rt library is dual licensed",
    "The libc++ library is dual licensed",
    "The libc++abi library is dual licensed",
    "The libunwind library is dual licensed",
    "Copyright (c) 2012 Pierre Curto", // MiniLZ4
    "(C) 1995-2022 Jean-loup Gailly and Mark Adler", // zlib
    "copyright (C) 1996-2010 Julian R Seward", // bzip2
    "liblzma is in the public domain",
    "For Zstandard software",
    "The author disclaims copyright to this source code", // SQLite
    "libffi - Copyright (c) 1996-2022",
    "https://github.com/pyodide/hiwire/tree/",
    "Copyright (c) 2017 Eric Wendelin", // stackframe
  ]) {
    expect(notices).toContain(line);
  }
  // Their licence texts appear in other entries too, so look for the headings.
  expect(notices).toContain("Pyodide 314.0.8\nLicence: MPL-2.0");
  expect(notices).toMatch(/@fontsource-variable\/atkinson-hyperlegible-next \S+\nLicence: OFL-1\.1/);
});
