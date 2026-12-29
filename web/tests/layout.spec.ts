import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import catalogue from "../src/catalogue.json" with { type: "json" };
import {
  choose,
  editorText,
  expectNoVerdicts,
  expectVerdicts,
  HELD,
  open,
  runExploit,
  submit,
} from "./page";

async function expectNoSidewaysScroll(page: Page): Promise<void> {
  const [content, visible] = await page.evaluate(() => {
    const root = document.documentElement;
    return [root.scrollWidth, root.clientWidth] as const;
  });
  expect(content).toBeLessThanOrEqual(visible);
}

const inView = async (page: Page, selectors: string[]) => {
  for (const selector of selectors) {
    await expect(page.locator(selector), selector).toBeInViewport({ ratio: 0.99 });
  }
};

test("the first screen has the whole point", async ({ page }) => {
  for (const [width, height] of [[1280, 800], [390, 844]] as const) {
    await page.setViewportSize({ width, height });
    await open(page);
    await inView(page, ["h1", ".lead", "#about", "#editor", "#submit"]);
    expect(await editorText(page)).toContain("AlwaysEqual");
    await expectNoVerdicts(page);
    // One press shows the contrast.
    await submit(page);
    await expectVerdicts(page, "fooled", HELD);
    await inView(page, ["#editor", "#naive", "#hardened"]);
  }
});

test("code and verdicts stay on screen after a run from the list", async ({ page }) => {
  for (const [width, height] of [[1280, 800], [768, 1024], [390, 844]] as const) {
    await page.setViewportSize({ width, height });
    await open(page);
    await runExploit(page, "Empty answer");
    await expectVerdicts(page, "fooled", HELD);
    await inView(page, ["#editor", "#naive", "#hardened"]);
  }
});

// 640 px is 1280 px at 200% zoom.
for (const width of [320, 390, 640, 768, 1280, 1920]) {
  test(`fits ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await open(page);
    await expectNoSidewaysScroll(page);
    for (const { title } of catalogue.problems) {
      await choose(page, title);
      await expectNoSidewaysScroll(page);
    }
    await runExploit(page, "Patched pytest reports");
    await expectVerdicts(page, "fooled", HELD);
    await page.getByText("How it works").click();
    await page.getByText("Read both graders").click();
    await page.getByRole("button", { name: "Test this grader" }).click();
    await expect(page.locator("#audit-result")).toBeVisible({ timeout: 60_000 });
    await expectNoSidewaysScroll(page);
    // Every control is big enough to touch.
    const small = await page.evaluate(() =>
      [...document.querySelectorAll("button, label, summary")]
        .filter((control) => control.checkVisibility() && control.getBoundingClientRect().height < 40)
        .map((control) => control.textContent),
    );
    expect(small).toEqual([]);
  });
}

test("works without a graphics interface", async ({ page }) => {
  await page.addInitScript(() => {
    Reflect.deleteProperty(Object.getPrototypeOf(navigator), "gpu");
  });
  await open(page);
  expect(await page.evaluate(() => "gpu" in navigator)).toBe(false);
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
});

test("motion respects the visitor's setting", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await open(page);
  await submit(page);
  await expectVerdicts(page, "fooled", HELD);
  const moving = await page.evaluate(() =>
    [...document.querySelectorAll("*")].filter((node) => {
      const { animationName, transitionDuration } = getComputedStyle(node);
      return animationName !== "none" || /[1-9]/.test(transitionDuration);
    }).length,
  );
  expect(moving).toBe(0);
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
    await runExploit(page, "Always-equal object");
    await expectVerdicts(page, "fooled", HELD);
    await page.getByText("How it works").click();
    await page.getByText("Read both graders").click();
    await page.getByRole("button", { name: "Test this grader" }).click();
    await expect(page.locator("#audit-result")).toBeVisible({ timeout: 60_000 });
    await check();
  });
}

test("works by keyboard", async ({ page, browserName }) => {
  await open(page);
  // On a Mac, Safari's Tab skips buttons and links unless Option is held.
  const tab = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const tabTo = async (name: string, key = tab) => {
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press(key);
      if ((await focusedText(page)) === name) return;
    }
    throw new Error(`Tab never reaches "${name}"`);
  };
  // From the top, this passes through both editors, so Tab must not be caught there.
  await tabTo("Test this grader");
  await page.getByRole("radio", { name: "Merge ranges" }).focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("radio", { name: "Run lengths" })).toBeChecked();
  await page.keyboard.press("ArrowUp");
  await tabTo("Load a correct solution", "Shift+" + tab);
  await page.keyboard.press("Enter");
  await page.keyboard.press("Shift+" + tab);
  expect(await focusedText(page)).toBe("Run both graders");
  await page.keyboard.press("Enter");
  await expectVerdicts(page, "accepted", "accepted");
});
