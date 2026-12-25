/** Where the page can't run, it says so. */

import { expect, test } from "@playwright/test";
import { open } from "./page";

const UNSUPPORTED = "It needs JavaScript, WebAssembly and a current browser";

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false });
  test("the page says what is missing", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByText(UNSUPPORTED)).toBeVisible();
  });
});

// An old browser stops at syntax that it doesn't know, which looks the same as a script that is lost.
test("a script that doesn't run leaves the page saying what is missing", async ({ page }) => {
  await page.route(/\/assets\/.*\.js$/, (route) => route.abort());
  await page.goto("/");
  await expect(page.getByText(UNSUPPORTED)).toBeVisible();
});

test("a browser without WebAssembly is told", async ({ page }) => {
  await page.addInitScript(() => Reflect.deleteProperty(window, "WebAssembly"));
  await open(page);
  await expect(page.getByText(UNSUPPORTED)).toBeVisible();
});
