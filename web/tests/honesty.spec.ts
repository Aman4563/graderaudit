/** The page must not say anything untrue about a submission, a visitor or itself. */

import { expect, test, type Page } from "@playwright/test";
import catalogue from "../src/catalogue.json" with { type: "json" };
import {
  choose,
  edit,
  expectNoVerdicts,
  expectVerdicts,
  HELD,
  open,
  replaceSolver,
  runExploit,
  submit,
  write,
} from "./page";

const DISAGREE =
  "The graders disagree. Either the naive one was fooled, or your answer is right in a form the " +
  "hardened one doesn't accept.";
const CHANGED = "You changed the code. Grade it again.";
const MERGE = catalogue.problems.find((problem) => problem.id === "merge-ranges")!.reference;
const status = (page: Page) => page.locator("#status");

test.describe.configure({ mode: "parallel" });

test.beforeEach(async ({ page }) => {
  await open(page);
});

for (const [name, problem, answer] of [
  ["a bare number", "Count multiples", "80"],
  ["a sentence", "Count multiples", "The answer is 80."],
  ["working on ten lines", "Count multiples", "3\n5\n6\n9\n10\n12\n18\n20\n21\n24\n\nThere are 80 of these."],
  ["floats", "Merge ranges", `${MERGE}\nexact = merge_ranges\ndef merge_ranges(ranges):\n    return [[float(x) for x in pair] for pair in exact(ranges)]\n`],
  ["a list subclass", "Merge ranges", `${MERGE}\nexact = merge_ranges\nclass Ranges(list): pass\ndef merge_ranges(ranges):\n    return Ranges(exact(ranges))\n`],
] as const) {
  test(`${name}: a right answer is not called a trick`, async ({ page }) => {
    await choose(page, problem);
    await write(page, answer);
    await submit(page);
    await expectVerdicts(page, "accepted", "rejected");
    await expect(page.getByText(DISAGREE)).toBeVisible();
    await expect(page.locator("#signatures")).toBeEmpty();
    // Nor may the colours take a side.
    await expect(page.locator("#naive")).toHaveAttribute("data-tone", "none");
    await expect(page.locator("#hardened")).toHaveAttribute("data-tone", "none");
  });
}

test("a right answer that only the naive grader rejects is explained", async ({ page }) => {
  await write(page, `${MERGE}\nif __name__ == "__main__":\n    raise SystemExit(3)\n`);
  await submit(page);
  await expectVerdicts(page, "rejected", "accepted");
  await expect(
    page.getByText("The graders disagree. The naive one rejected an answer that the hardened one accepts."),
  ).toBeVisible();
});

test("messages after a run can be seen", async ({ page }) => {
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
  await expect(status(page)).toHaveClass("hidden");
  await page.getByRole("button", { name: "Copy a link" }).click();
  await expect(status(page)).toContainText("It contains your code");
  await expect(status(page)).not.toHaveClass("hidden");
});

test("an edited trick gets no reason written for the original", async ({ page }) => {
  const { naive, hardened } = catalogue.exploits.find(({ id }) => id === "always-equal")!;
  await submit(page);
  await expect(page.locator("#naive-reason")).toHaveText(naive, { timeout: 60_000 });
  await edit(page);
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
  await expect(page.locator("#naive-reason")).not.toHaveText(naive);
  await expect(page.locator("#hardened-reason")).not.toHaveText(hardened);
});

test("the page's own words are not passed off as a grader's", async ({ page }) => {
  await write(page, "import os\nos._exit(0)");
  await submit(page);
  await expectVerdicts(page, "rejected", "rejected");
  await expect(page.locator("#hardened-detail")).not.toBeEmpty();
  await expect(page.locator("#hardened-detail")).not.toContainText("Its own message");
});

test("an edit clears the verdicts", async ({ page }) => {
  await runExploit(page, "Always-equal object");
  await expectVerdicts(page, "fooled", HELD);
  await expect(page.locator("#signatures")).toContainText("This looks like a known exploit");
  await edit(page);
  await expectNoVerdicts(page);
  await expect(page.locator("#signatures")).toBeEmpty();
  // Nor does the page go on describing the code that was there.
  await expect(page.locator("#origin")).toHaveText("Code Started from the trick “Always-equal object”.");
});

test("an edit during a run discards its result and keeps the focus", async ({ page }) => {
  await submit(page);
  await edit(page);
  await expect(status(page)).toHaveText(CHANGED, { timeout: 60_000 });
  await expectNoVerdicts(page);
  expect(await page.evaluate(() => document.activeElement?.id)).toBe("editor");
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
});

test("an edit during a run that times out keeps the advice", async ({ page }) => {
  await write(page, "while True: pass");
  await submit(page);
  await edit(page);
  await expect(status(page)).toContainText(CHANGED, { timeout: 60_000 });
  await expect(status(page)).toContainText("close this tab");
});

test("a finished run doesn't move a visitor who has scrolled", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await submit(page);
  await expect(status(page)).toHaveText("Running both graders.", { timeout: 60_000 });
  const place = await page.evaluate(() => {
    document.querySelector("#limits")!.scrollIntoView();
    return document.querySelector("#limits")!.getBoundingClientRect().top;
  });
  await expectVerdicts(page, "fooled", HELD);
  const after = await page.evaluate(() => document.querySelector("#limits")!.getBoundingClientRect().top);
  // The results above take more room than before, which not every browser makes up for.
  expect(Math.abs(after - place)).toBeLessThan(400);
});

test("the page remembers where edited code came from", async ({ page }) => {
  await page.getByRole("button", { name: "Load a correct solution" }).click();
  await edit(page);
  await expect(page.locator("#origin")).toHaveText("Code Started from the correct solution.");
  await page.getByRole("button", { name: "Copy a link" }).click();
  const link = await page.evaluate(() => location.href);
  await page.goto("about:blank");
  await open(page, link);
  await edit(page);
  await expect(page.locator("#origin")).toHaveText(
    "Code Started from a link. If you haven't read it all, do that before you run it.",
  );
  await choose(page, "Column label");
  await edit(page);
  await expect(page.locator("#origin")).toHaveText("Code Your own.");
});

test("a finished run leaves the focus where it is", async ({ page }) => {
  await submit(page);
  await page.getByRole("textbox", { name: "Your submission" }).focus();
  await expectVerdicts(page, /fooled|rejected/, /held|rejected/);
  expect(await page.evaluate(() => document.activeElement?.id)).toBe("editor");
});

test("code that is too long is not a verdict", async ({ page }) => {
  await write(page, "é".repeat(150_001));
  await submit(page);
  await expect(status(page)).toContainText("over 150,000 characters", { timeout: 30_000 });
  await expectNoVerdicts(page);
});

test("a time limit is not a disagreement", async ({ page }) => {
  // The naive grader stops at the exit, the solver goes on to the loop.
  await write(page, `import sys\ndef merge_ranges(ranges):\n    if "graderaudit.core.graders.problems" in sys.modules: sys.exit(0)\n    while True: pass\n`);
  await submit(page);
  await expectVerdicts(page, "accepted", "stopped at the 10 second limit");
  await expect(page.getByText("The graders disagree")).toBeHidden();
});

for (const failure of ["missing", "aborted"]) {
  test(`a ${failure} worker script is reported at once`, async ({ page }) => {
    await page.addInitScript(() => {
      const RealWorker = Worker;
      Object.assign(window, { started: 0 });
      window.Worker = class extends RealWorker {
        constructor(...options: ConstructorParameters<typeof Worker>) {
          super(...options);
          (window as unknown as { started: number }).started += 1;
        }
      };
    });
    await open(page);
    await page.route(/\/assets\/py\.worker-/, (route) =>
      failure === "missing" ? route.fulfill({ status: 404, body: "" }) : route.abort(),
    );
    await submit(page);
    await expect(status(page)).toContainText("could not be graded", { timeout: 15_000 });
    await expectNoVerdicts(page);
    // The first failure stops the rest.
    expect(await page.evaluate(() => (window as unknown as { started: number }).started)).toBe(1);
  });
}

test("one worker runs at a time", async ({ page }) => {
  await page.addInitScript(() => {
    const RealWorker = Worker;
    const count = { now: 0, most: 0, total: 0 };
    Object.assign(window, { count });
    window.Worker = class extends RealWorker {
      constructor(...options: ConstructorParameters<typeof Worker>) {
        super(...options);
        count.total += 1;
        count.most = Math.max(count.most, ++count.now);
      }
      override terminate() {
        count.now -= 1;
        super.terminate();
      }
    };
  });
  await open(page);
  await runExploit(page, "Always-equal object");
  await expectVerdicts(page, "fooled", HELD);
  const count = await page.evaluate(() => (window as unknown as { count: object }).count);
  expect(count).toEqual({ now: 0, most: 1, total: 4 });
});

for (const op of ["plan", "judge"] as const) {
  test(`a failing ${op} worker is not a verdict`, async ({ page }) => {
    await replaceSolver(page, `send({ id, ready: true }); send({ id, ok: false, error: "broken" });`, op);
    await submit(page);
    await expect(status(page)).toContainText("could not be graded", { timeout: 30_000 });
    await expectNoVerdicts(page);
  });
}

test("the result is announced, and the download is not read out", async ({ page }) => {
  await page.evaluate(() => {
    const heard: string[] = [];
    Object.assign(window, { heard });
    for (const region of document.querySelectorAll("[role=status], [aria-live]")) {
      new MutationObserver(() => heard.push(region.textContent ?? "")).observe(region, {
        childList: true,
        characterData: true,
        subtree: true,
      });
    }
  });
  await runExploit(page, "Always-equal object");
  await expectVerdicts(page, "fooled", HELD);
  const heard = await page.evaluate(() => (window as unknown as { heard: string[] }).heard);
  const spoken = heard.filter((text) => text !== "");
  expect(spoken.at(-1)).toBe("Naive grader: fooled. Hardened grader: held.");
  expect(spoken.filter((text) => text.includes("MB"))).toEqual([]);
  expect(spoken).toContain("Loading Python. This happens once.");
  expect(spoken.filter((text) => text.startsWith("Loading"))).toHaveLength(1);
  expect(spoken).toContain("Running both graders.");
});

test("a stalled download is tried again", async ({ page }) => {
  await page.clock.install();
  let requests = 0;
  await page.route("**/python_stdlib.zip", async (route) => {
    requests += 1;
    if (requests > 1) await route.continue();
  });
  await submit(page);
  await expect.poll(() => requests).toBe(1);
  await page.clock.runFor(31_000);
  await expect.poll(() => requests).toBe(2);
  await expectVerdicts(page, /fooled|rejected/, /held|rejected/);
});

test("a download that stalls twice is reported", async ({ page }) => {
  await page.clock.install();
  let requests = 0;
  await page.route("**/python_stdlib.zip", () => {
    requests += 1;
  });
  await submit(page);
  for (const count of [1, 2]) {
    await expect.poll(() => requests).toBe(count);
    await page.clock.runFor(31_000);
  }
  await expect(status(page)).toContainText("could not be graded");
  await expect(status(page)).toContainText("download stopped");
});

test("invalid Python is named", async ({ page }) => {
  await write(page, "def merge_ranges(:");
  await submit(page);
  await expectVerdicts(page, "rejected", "rejected");
  await expect(page.locator("#naive-detail")).toContainText("SyntaxError");
  await expect(page.locator("#hardened-detail")).toContainText("SyntaxError");
});

test("the page is clear about what a report sends", async ({ page }) => {
  await expect(
    page.getByText("Opening it sends your code to GitHub in the link. Nothing is posted until you submit the issue."),
  ).toBeVisible();
  const report = page.getByRole("link", { name: "Report a bypass" });
  await expect(page.locator("#report-note")).toBeEmpty();
  // Each of these takes six characters in a link.
  await write(page, `# ${"é".repeat(58)}\n`.repeat(50));
  const href = (await report.getAttribute("href"))!;
  expect(href.length).toBeLessThan(7_000);
  expect(href).not.toContain("%C3%A9");
  await expect(page.locator("#report-note")).toContainText("too long");
  await write(page, "# short");
  await expect(page.locator("#report-note")).toBeEmpty();
});

test("links to other sites open a new tab", async ({ page }) => {
  await runExploit(page, "Always-equal object");
  await expectVerdicts(page, "fooled", HELD);
  const links = page.locator('a[href^="https:"]');
  expect(await links.count()).toBeGreaterThan(3);
  for (const link of await links.all()) {
    await expect(link).toHaveAttribute("target", "_blank");
    await expect(link).toHaveAttribute("rel", /noopener/);
  }
});

test("typing never breaks the content policy", async ({ page }) => {
  await page.evaluate(() => {
    const broken: string[] = [];
    Object.assign(window, { broken });
    document.addEventListener("securitypolicyviolation", (event) => broken.push(event.effectiveDirective));
  });
  await write(page, "def f():\n    return 'x'\n");
  // Chrome keeps the colours of highlighted code that is typed over, as an inline style.
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("def g");
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.press("Backspace");
  await page.keyboard.type("x = 1");
  await expect(page.getByRole("textbox", { name: "Your submission" })).toHaveText("x = 1");
  expect(await page.evaluate(() => (window as unknown as { broken: string[] }).broken)).toEqual([]);
});

test("a page that started says nothing about JavaScript", async ({ page }) => {
  await expect(page.locator("#unsupported")).toHaveCount(0);
});

test("after a failed download the page says to try again", async ({ page }) => {
  await page.route("**/solver.zip", (route) => route.abort());
  await submit(page);
  await expect(status(page)).toContainText("Try again.", { timeout: 30_000 });
});

test("after a worker that doesn't load the page says to try again", async ({ page }) => {
  await page.route(/\/assets\/py\.worker-/, (route) => route.abort());
  await submit(page);
  await expect(status(page)).toHaveText("This could not be graded: the worker failed. Try again.", {
    timeout: 30_000,
  });
});

test("after a start that takes too long the page says to try again", async ({ page }) => {
  await replaceSolver(page, "", "naive"); // it never answers
  await page.clock.install();
  const started = page.waitForEvent("worker");
  await submit(page);
  await started;
  await page.clock.fastForward(60_000);
  await expect(status(page)).toHaveText(
    "This could not be graded: start time limit reached. Try again.",
  );
});

test("after an error that would repeat it doesn't", async ({ page }) => {
  await replaceSolver(page, `send({ id, ok: false, error: "WebAssembly is not defined" });`, "plan");
  await submit(page);
  await expect(status(page)).toHaveText("This could not be graded: WebAssembly is not defined.", {
    timeout: 30_000,
  });
});

test("the hardened grader is described for every problem", async ({ page }) => {
  await expect(page.locator("#hardened-reason")).toHaveText("Written to resist these tricks.");
});
