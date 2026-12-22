/** Checks a deployed copy: SITE_URL=https://… npx playwright test live */

import { expect, test } from "@playwright/test";
import vercel from "../vercel.json" with { type: "json" };
import {
  choose,
  expectNoVerdicts,
  expectVerdicts,
  HELD,
  idleWorker,
  open,
  runExploit,
  submit,
} from "./page";

const SITE = process.env["SITE_URL"];
// For a deployment that asks for a sign-in. Never print it.
const BYPASS = process.env["VERCEL_AUTOMATION_BYPASS_SECRET"];

/** The headers that vercel.json asks for on a file that exists. */
function configured(path: string): Record<string, string> {
  const rules = vercel.routes.filter(({ src }) => src && new RegExp(`^${src}$`).test(path));
  return Object.fromEntries(
    rules.flatMap(({ headers }) =>
      Object.entries(headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]),
    ),
  );
}

test.skip(!SITE, "SITE_URL is not set");

test.beforeEach(async ({ page }) => {
  if (BYPASS) {
    // Swaps the secret for a cookie, so that it is sent to this site only.
    await page.request.get("/", {
      headers: { "x-vercel-protection-bypass": BYPASS, "x-vercel-set-bypass-cookie": "true" },
    });
  }
  await open(page);
});

test("headers are the configured ones", async ({ page }) => {
  const script = page.waitForRequest(/\/assets\/py\.worker-/);
  await submit(page);
  const worker = new URL((await script).url()).pathname;
  // A preview has a script tag from the host's own site, which the policy blocks.
  const assets = await page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>("script[src], link[rel=stylesheet]")]
      .map((node) => new URL(node.getAttribute("src") ?? node.getAttribute("href")!, location.href))
      .filter(({ origin }) => origin === location.origin)
      .map(({ pathname }) => pathname),
  );
  expect(assets.length).toBeGreaterThan(1);
  const paths = ["/", worker, ...assets, "/core.zip", "/pyodide/pyodide.mjs", "/THIRD-PARTY-NOTICES.txt"];
  for (const path of paths) {
    const response = await page.request.get(path);
    expect(response.status(), path).toBe(200);
    expect(response.headers(), path).toMatchObject(configured(path));
  }
  expect(configured("/")["content-security-policy"]).toContain("connect-src 'self'");
  expect(configured(worker)["content-security-policy"]).toContain("connect-src 'none'");
  expect(configured(worker)["cache-control"]).toContain("immutable");
});

test("a worker can't download the answers", async ({ page }) => {
  const worker = await idleWorker(page);
  const outcome = await worker.evaluate(() =>
    fetch(`${location.origin}/core.zip`).then(
      () => "reached",
      () => "blocked",
    ),
  );
  expect(outcome).toBe("blocked");
  expect((await page.request.get("/core.zip")).ok()).toBe(true);
});

test("an exploit fools only the naive grader, and a right solution passes both", async ({ page }) => {
  const elsewhere: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.protocol !== "data:" && url.origin !== new URL(SITE!).origin) elsewhere.push(url.origin);
  });
  await runExploit(page, "Always-equal object");
  await expectVerdicts(page, "fooled", HELD);
  await page.getByRole("button", { name: "Load a correct solution" }).click();
  await submit(page);
  await expectVerdicts(page, "accepted", "accepted");
  // The problem that needs pytest loads more files.
  await choose(page, "Run lengths");
  await page.getByRole("button", { name: "Load a correct solution" }).click();
  await submit(page);
  await expectVerdicts(page, "accepted", "accepted");
  expect(elsewhere).toEqual([]);
});

test("a missing worker script is reported at once", async ({ page }) => {
  const missing = new URL("/assets/py.worker-missing.js", SITE).href;
  const answer = await page.request.get(missing);
  expect(answer.status()).toBe(404);
  // Otherwise a browser that asked at a bad moment would remember the 404 for a year.
  expect(answer.headers()["cache-control"] ?? "").not.toContain("immutable");
  await page.route(/\/assets\/py\.worker-/, async (route) =>
    route.fulfill({ response: await route.fetch({ url: missing }) }),
  );
  await submit(page);
  await expect(page.locator("#status")).toContainText("could not be graded", { timeout: 15_000 });
  await expectNoVerdicts(page);
});

test("the licence page opens", async ({ page }) => {
  await page.getByRole("link", { name: "Licences" }).click();
  await expect(page).toHaveURL(/THIRD-PARTY-NOTICES\.txt$/);
  await expect(page.locator("body")).toContainText("Mozilla Public License Version 2.0");
  await expect(page.locator("body")).toContainText("SIL OPEN FONT LICENSE");
  const response = await page.request.get("/THIRD-PARTY-NOTICES.txt");
  expect(response.headers()["content-type"]).toContain("text/plain");
});
