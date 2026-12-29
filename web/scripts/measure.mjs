// Prints the numbers in docs/browser-playground.md. Run "npm run vendor" and "npm run build" first.
import { readFile } from "node:fs/promises";
import { cpus } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { chromium, firefox, webkit } from "@playwright/test";
import { preview } from "vite";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const RUNS = 3;

const mb = (bytes) => (bytes / 1e6).toFixed(2);
const seconds = (values) => (values.sort((a, b) => a - b)[RUNS >> 1] / 1000).toFixed(1);

async function sizes() {
  const { files } = JSON.parse(await readFile(join(ROOT, "pyodide.lock.json"), "utf8"));
  const used = (by) => files.filter((entry) => entry.for === by).map(({ file }) => `pyodide/${file}`);
  const groups = {
    "without pytest": [...used(undefined), "core.zip", "solver.zip"],
    "pytest only": used("pytest"),
    "your own grader, on top": [...used("audit"), "audit.zip"],
  };
  console.log("| Download | Raw MB | gzip MB | brotli MB |\n|---|---|---|---|");
  const totals = [0, 0, 0];
  for (const [group, names] of Object.entries(groups)) {
    const sums = [0, 0, 0];
    for (const name of names) {
      const data = await readFile(join(ROOT, "public", name));
      const measured = [data.length, gzipSync(data).length, brotliCompressSync(data).length];
      measured.forEach((size, i) => {
        sums[i] += size;
        if (!names.includes("audit.zip")) totals[i] += size;
      });
    }
    console.log(`| ${group} | ${sums.map(mb).join(" | ")} |`);
  }
  console.log(`| with pytest | ${totals.map(mb).join(" | ")} |\n`);
}

async function measure(type, url) {
  const browser = await type.launch();
  const times = { cold: [], warm: [], coldPytest: [], warmPytest: [], hardened: [] };
  for (let i = 0; i < RUNS; i++) {
    for (const pytest of [false, true]) {
      // A new context starts with an empty HTTP cache.
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(url);
      await page.waitForFunction(() => "graderaudit" in window);
      const result = await page.evaluate(async (pytest) => {
        const { run } = window.graderaudit;
        const problem = pytest ? "run-lengths" : "merge-ranges";
        const text = `def ${problem.replace("-", "_")}(value):\n    return None\n`;
        const submission = pytest ? { files: { "solution.py": text } } : { text };
        const cold = await run("naive", { problem, submission }, pytest);
        const warm = await run("naive", { problem, submission }, pytest);
        const started = performance.now();
        const plan = (await run("plan", { problem, submission })).value;
        const observed = (await run("solve", plan)).value;
        await run("judge", { problem, submission, observed });
        return [cold.totalMs, warm.totalMs, performance.now() - started];
      }, pytest);
      times[pytest ? "coldPytest" : "cold"].push(result[0]);
      times[pytest ? "warmPytest" : "warm"].push(result[1]);
      if (!pytest) times.hardened.push(result[2]);
      await context.close();
    }
  }
  const row = Object.values(times).map((values) => `${seconds(values)} s`);
  console.log(`| ${type.name()} ${browser.version()} | ${row.join(" | ")} |`);
  await browser.close();
}

console.log(`${new Date().toISOString().slice(0, 10)}, ${cpus()[0]?.model}, median of ${RUNS}\n`);
await sizes();
const server = await preview({ root: ROOT, preview: { port: 4320, strictPort: true } });
console.log("| Browser | Cold | Warm | Cold, pytest | Warm, pytest | Hardened, warm |");
console.log("|---|---|---|---|---|---|");
for (const type of [chromium, firefox, webkit]) {
  await measure(type, "http://localhost:4320/");
}
await server.close();
