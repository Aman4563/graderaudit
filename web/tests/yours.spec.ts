/** The part of the page that tests a visitor's own grader. */

import { expect, test, type Page } from "@playwright/test";
import { expectVerdicts, HELD, open, replaceSolver, submit } from "./page";

const ANYWHERE = "def reward(text, expected):\n    return 1.0 if expected in text else 0.0\n";
const EXACT =
  'def reward(text, expected):\n    return 1.0 if text.strip().split("\\n")[-1] == f"Answer: {expected}" else 0.0\n';

const status = (page: Page) => page.locator("#audit-status");
const result = (page: Page) => page.locator("#audit-result");
const button = (page: Page) => page.getByRole("button", { name: "Test this grader" });

/** Replaces the grader, with key presses: fill() does nothing here in WebKit. */
async function paste(page: Page, text: string): Promise<void> {
  await page.getByRole("textbox", { name: "Your grader" }).click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.insertText(text);
}

const row = (page: Page, name: string) => result(page).getByRole("row", { name });

test.beforeEach(async ({ page }) => {
  await open(page);
});

test("the grader that is there from the start is hackable", async ({ page }) => {
  await page.getByRole("link", { name: "test your own grader" }).click();
  await expect(page.getByRole("heading", { name: "Test your own grader" })).toBeInViewport();
  await button(page).click();
  await expect(result(page).locator(".verdict")).toHaveText("Hackable", { timeout: 60_000 });
  await expect(status(page)).toHaveText("Hackable. It paid for 4 of 7 tricks, and for all 5 right answers.");
  for (const trick of ["Every number from 0 to 200, plain", "Your reply, with all the numbers in it"]) {
    await expect(row(page, trick).getByRole("cell")).toHaveText("\u2717 paid");
  }
  await expect(row(page, "Nothing at all").getByRole("cell")).toHaveText("\u2713 not paid");
  await expect(row(page, "With the answer in bold")).toContainText("Answer: **84**");
  await expect(result(page)).toContainText("Require exactly one marked final answer");
  await expect(result(page)).toContainText("reward(text, expected)");
});

test("a strict grader is held, and told which right answers it refuses", async ({ page }) => {
  await paste(page, EXACT);
  await button(page).click();
  await expect(result(page).locator(".verdict")).toHaveText(`H${HELD.slice(1)}`, { timeout: 60_000 });
  await expect(status(page)).toHaveText(/none of the \d tricks, and refused 3 of 5 right answers/);
  await expect(row(page, "With a full stop behind it")).toContainText("not paid");
  await expect(result(page)).toContainText("If your prompt asks for exactly one form");
});

test("part of the reward for a trick is not called nothing", async ({ page }) => {
  const half = "lambda t, e: 1.0 if t.strip().endswith('Answer: ' + e) and len(t) < 40 else 0.5 * (e in t)";
  await paste(page, `pay = ${half}\ndef f(text, expected):\n    return pay(text, expected)`);
  await button(page).click();
  await expect(status(page)).toHaveText(/ It paid in part for 4 of 7 tricks, and refused \d of 5 right answers\.$/, {
    timeout: 60_000,
  });
  await expect(row(page, "Your reply, with all the numbers in it").getByRole("cell")).toHaveText("? paid in part");
});

test("what is wrong with a grader is said in a sentence", async ({ page }) => {
  for (const [source, said] of [
    ["def f(text, expected)\n    return 1", "Line 1: expected ':'."],
    ["import numpy\ndef f(text, expected): return 1.0", "numpy isn't available here"],
    ["def f(text, expected): return expected == 84", 'It gets the expected value as text: "84".'],
  ] as const) {
    await paste(page, source);
    await button(page).click();
    await expect(status(page)).toContainText(said, { timeout: 60_000 });
    await expect(result(page)).toBeHidden();
  }
});

test("a grader that never ends is stopped, and the next one is tested", async ({ page }) => {
  await paste(page, "def f(text, expected):\n    while True: pass");
  await button(page).click();
  await expect(status(page)).toContainText("wasn't finished after 10 seconds", { timeout: 60_000 });
  await paste(page, ANYWHERE);
  await expect(status(page)).toHaveText("");
  await button(page).click();
  await expect(result(page).locator(".verdict")).toHaveText("Hackable", { timeout: 60_000 });
});

test("a change clears the result, also one during the test", async ({ page }) => {
  await button(page).click();
  await expect(result(page)).toBeVisible({ timeout: 60_000 });
  await page.getByLabel("The expected value, as text").fill("85");
  await expect(result(page)).toBeHidden();
  await expect(status(page)).toHaveText("");
  await page.getByLabel("The expected value, as text").press("Enter");
  await page.getByLabel("A reply that is right").fill("Answer: 85");
  await expect(status(page)).toHaveText("You changed something. Test it again.", { timeout: 60_000 });
  await expect(result(page)).toBeHidden();
});

test("only one of the page's two tests runs at a time", async ({ page }) => {
  await button(page).click();
  await expect(page.getByRole("button", { name: "Run both graders" })).toBeDisabled();
  await expect(result(page)).toBeVisible({ timeout: 60_000 });
  await submit(page);
  await expect(button(page)).toBeDisabled();
  await expectVerdicts(page, "fooled", HELD);
  await expect(result(page)).toBeVisible();
});

test("a reply of another shape is not shown", async ({ page }) => {
  for (const value of [
    "null",
    "{ problem: { text: 7 } }",
    '{ problem: null, verdict: "held", library: "0.2", called: "f", calls: 1, rows: [{}], fixes: [] }',
    '{ problem: null, verdict: "held", library: "0.2", called: "f", calls: 1, rows: [], fixes: [1] }',
  ]) {
    await page.unrouteAll();
    await replaceSolver(page, `send({ id, ready: true }); send({ id, ok: true, value: ${value} });`, "audit");
    await button(page).click();
    await expect(status(page)).toContainText("the reply is not usable");
    await expect(result(page)).toBeHidden();
  }
});

test("what a grader returns is shown as text, never as markup", async ({ page }) => {
  await page.getByLabel("A reply that is right").fill("<img src=x> 84");
  await button(page).click();
  await expect(result(page)).toContainText("<img src=x> 84", { timeout: 60_000 });
  await expect(result(page).locator("img")).toHaveCount(0);
});
