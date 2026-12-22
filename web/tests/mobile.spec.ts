import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { choose, expectVerdicts, HELD, open, submit } from "./page";

async function expectNoSidewaysScroll(page: Page): Promise<void> {
  const [content, visible] = await page.evaluate(() => {
    const root = document.documentElement;
    return [root.scrollWidth, root.clientWidth] as const;
  });
  expect(content).toBeLessThanOrEqual(visible);
}

test("phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => {
    Reflect.deleteProperty(Object.getPrototypeOf(navigator), "gpu");
  });
  await open(page);
  expect(await page.evaluate(() => "gpu" in navigator)).toBe(false);
  await expectNoSidewaysScroll(page);
  for (const title of ["Run lengths", "Count multiples", "Merge ranges"]) {
    await choose(page, title);
    await expectNoSidewaysScroll(page);
  }
  await page.getByRole("button", { name: "Load a correct solution" }).click();
  await submit(page);
  await expectVerdicts(page, "accepted", "accepted");
  await page.locator("#gallery li").first().getByRole("button").click();
  await expectVerdicts(page, "fooled", HELD);
  await expectNoSidewaysScroll(page);
});

const focusedText = (page: Page) =>
  page.evaluate(() => document.activeElement?.textContent?.trim());

for (const colorScheme of ["light", "dark"] as const) {
  test(`accessible, ${colorScheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme });
    const check = async () => {
      const { violations } = await new AxeBuilder({ page }).analyze();
      const bad = violations.filter(({ impact }) => impact === "serious" || impact === "critical");
      expect(bad.map(({ id, nodes }) => [id, nodes.map(({ target }) => target)])).toEqual([]);
    };
    await open(page);
    await check();
    await page.locator("#gallery li").first().getByRole("button").click();
    await expectVerdicts(page, "fooled", HELD);
    await check();
  });
}

test("works by keyboard", async ({ page, browserName }) => {
  await open(page);
  // On a Mac, Safari's Tab skips buttons and links unless Option is held.
  const tab = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const tabTo = async (name: string) => {
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press(tab);
      if ((await focusedText(page)) === name) return;
    }
    throw new Error(`Tab never reaches "${name}"`);
  };
  await page.getByRole("radio", { name: "Merge ranges" }).focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("radio", { name: "Run lengths" })).toBeChecked();
  await page.keyboard.press("ArrowUp");
  // On the way, this passes through the editor, so Tab must not be caught there.
  await tabTo("Load a correct solution");
  await page.keyboard.press("Enter");
  await page.keyboard.press("Shift+" + tab);
  expect(await focusedText(page)).toBe("Grade it");
  await page.keyboard.press("Enter");
  await expectVerdicts(page, "accepted", "accepted");
});
