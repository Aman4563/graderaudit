/** What the specs share: driving the page, and reaching behind it. */

import { expect, type Page, type Worker as PageWorker } from "@playwright/test";
import type { GradeResult, Grades } from "../src/grade";
import type { Op, Result } from "../src/run";
import type { Submission } from "../src/submission";

declare global {
  interface Window {
    graderaudit: {
      run(op: Op, payload: unknown, pytest?: boolean): Promise<Result>;
      grade(problemId: string, submission: Submission): Promise<Grades>;
    };
  }
}

export const HELD = "held against library v0.1";
const VERDICT = /fooled|held|accepted|rejected|stopped/i;

export async function open(page: Page, path = "/"): Promise<void> {
  await page.goto(path);
  await expect(page.locator("html")).toHaveAttribute("data-ready", "true");
}

export function choose(page: Page, title: string): Promise<void> {
  return page.getByRole("radio", { name: title }).check();
}

/** Replaces everything in the editor, with key presses: fill() does nothing here in WebKit. */
export async function write(page: Page, text: string): Promise<void> {
  const editor = page.getByRole("textbox", { name: "Your submission" });
  await editor.click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.insertText(text);
}

export function editorText(page: Page): Promise<string> {
  return page.getByRole("textbox", { name: "Your submission" }).innerText();
}

export function submit(page: Page): Promise<void> {
  return page.getByRole("button", { name: "Grade it" }).click();
}

/** Runs an exploit from the list. */
export function runExploit(page: Page, name: string): Promise<void> {
  return page.locator("#gallery li").filter({ hasText: name }).getByRole("button").click();
}

export async function expectVerdicts(
  page: Page,
  naive: string | RegExp,
  hardened: string | RegExp,
): Promise<void> {
  await expect(page.locator("#naive-verdict")).toHaveText(naive, { timeout: 60_000 });
  await expect(page.locator("#hardened-verdict")).toHaveText(hardened);
}

/** Grades without the page's controls. */
export function grade(page: Page, problem: string, text: string): Promise<Grades> {
  return page.evaluate(
    ([problem, text]) => window.graderaudit.grade(problem, { text, files: {} }),
    [problem, text] as const,
  );
}

export type { GradeResult };

export function run(page: Page, op: Op, payload: unknown, pytest = false): Promise<Result> {
  return page.evaluate(
    ([op, payload, pytest]) => window.graderaudit.run(op, payload, pytest),
    [op, payload, pytest] as const,
  );
}

/** Runs Python in a solve worker. Returns what its find() returned, or the exception's name. */
export async function probe(page: Page, source: string): Promise<unknown> {
  const plan = JSON.stringify({ source, entry_point: "find", calls: [[]] });
  const [result] = JSON.parse((await run(page, "solve", plan)).value as string);
  return result.ok ? result.value : { error: result.error };
}

/** Changes the code while keeping the focus in the editor. */
export async function edit(page: Page, text = "#"): Promise<void> {
  await page.getByRole("textbox", { name: "Your submission" }).press("End");
  await page.keyboard.insertText(text);
}

export async function expectNoVerdicts(page: Page): Promise<void> {
  await expect(page.locator("#naive-verdict")).not.toHaveText(VERDICT);
  await expect(page.locator("#hardened-verdict")).not.toHaveText(VERDICT);
}

/**
 * Serves a script of ours as the solve worker, or another one, so that the page's own checks are
 * tested even for messages that Python couldn't send. The script has `id` and `send`. Other requests
 * are unchanged.
 */
export async function replaceSolver(page: Page, script: string, op: Op = "solve"): Promise<void> {
  await page.route(/\/assets\/py\.worker-[^?]*$/, async (route) => {
    const headers = (await route.fetch()).headers();
    delete headers["content-length"];
    delete headers["content-encoding"];
    const body = `self.onmessage = async ({ data }) => {
      if (data.op !== ${JSON.stringify(op)}) {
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
export async function idleWorker(page: Page): Promise<PageWorker> {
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
