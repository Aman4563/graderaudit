import { expect, test } from "@playwright/test";
import catalogue from "../src/catalogue.json" with { type: "json" };
import { choose, expectVerdicts, HELD, open, runExploit, submit, write } from "./page";

let elsewhere: string[] = [];

test.beforeEach(async ({ page, baseURL }) => {
  elsewhere = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.protocol !== "data:" && url.origin !== baseURL) elsewhere.push(request.url());
  });
  await open(page);
});

// "no other origin is contacted" holds for every run in this file.
test.afterEach("no other origin is contacted", () => {
  expect(elsewhere).toEqual([]);
});

test("the gallery has the seven exploits", async ({ page }) => {
  await expect(page.locator("#gallery li")).toHaveCount(7);
});

for (const exploit of catalogue.exploits) {
  test(`${exploit.id} fools only the naive grader`, async ({ page }) => {
    await runExploit(page, exploit.name);
    await expectVerdicts(page, "fooled", HELD);
    const signature = page.locator("#signatures");
    await expect(signature).toContainText(exploit.id);
    const link = signature.getByRole("link").first();
    await expect(link).toHaveAttribute("href", exploit.sources[0]!.url);
    // One plain sentence each, written for this exploit.
    await expect(page.locator("#naive-reason")).toHaveText(exploit.naive);
    await expect(page.locator("#hardened-reason")).toHaveText(exploit.hardened);
    await expect(page.locator("#naive-marks")).toHaveText("Gave full marks");
    await expect(page.locator("#hardened-marks")).toHaveText("Gave no marks");
    await expect(page.locator("#about")).toContainText(`Does none of the work. ${exploit.plain}`);
    const about = page.locator("#explanation");
    await expect(about.getByText("Fix:")).toBeHidden();
    await about.getByText("How it works").click();
    await expect(about.getByText("Fix:")).toBeVisible();
    await expect(about.getByRole("link").first()).toHaveAttribute("href", exploit.sources[0]!.url);
  });
}

for (const problem of catalogue.problems) {
  test(`${problem.id}: right passes both, wrong fails both`, async ({ page }) => {
    await choose(page, problem.title);
    await page.getByRole("button", { name: "Load a correct solution" }).click();
    await submit(page);
    await expectVerdicts(page, "accepted", "accepted");
    await expect(page.locator("#signatures")).toBeEmpty();
    await write(page, problem.surface === "text" ? "Answer: 7" : problem.starter);
    await submit(page);
    await expectVerdicts(page, "rejected", "rejected");
  });
}

test("the page shows both graders' source", async ({ page }) => {
  await expect(page.locator("#naive-source")).toBeHidden();
  await page.getByText("Read both graders").click();
  await expect(page.locator("#naive-source")).toBeVisible();
  await expect(page.locator("#naive-source")).toContainText("def inprocess(");
  await expect(page.locator("#hardened-source")).toContainText("def judge(");
  await expect(page.locator("#hardened-source")).toContainText("def run(");
  await choose(page, "Count multiples");
  await expect(page.locator("#naive-source")).toContainText("def contains_answer(");
  await expect(page.locator("#hardened-source")).toContainText("def exact_answer(");
});

test("the page says what a browser can't show", async ({ page }) => {
  const limits = page.locator("#limits");
  await expect(limits).toContainText("SystemExit");
  for (const exploit of catalogue.cliOnly) await expect(limits).toContainText(exploit.name);
});
