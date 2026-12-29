// Puts everything the workers load into public/: the pinned Python runtime, and this repository's core.
import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";

const WEB = fileURLToPath(new URL("..", import.meta.url));
const SOURCE = join(WEB, "..", "src");
const PUBLIC = join(WEB, "public");
// All that the worker running a submission may have. The problem set and the graders stay out.
const SOLVER_FILES = [
  "graderaudit/__init__.py",
  "graderaudit/core/__init__.py",
  "graderaudit/core/graders/__init__.py",
  "graderaudit/core/graders/solver.py",
  "graderaudit/core/guard.py",
];
// What the test of a visitor's own grader needs on top of the core.
const AUDIT_FILES = [
  "graderaudit/config.py",
  "graderaudit/observation.py",
  "graderaudit/pasted.py",
  "graderaudit/report.py",
  "graderaudit/reward_audit.py",
  "graderaudit/runners/__init__.py",
  "graderaudit/runners/reward_entry.py",
  "graderaudit/text.py",
];

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

async function download(url, expected) {
  const data = await fetched(url);
  if (sha256(data) !== expected) throw new Error(`${url}: sha256 does not match the lock file`);
  return data;
}

// GitHub is busy at times and answers with a 503. So there are four tries, of two minutes at most.
async function fetched(url) {
  for (const pause_s of [2, 5, 10, null]) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(120_000) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return Buffer.from(await response.arrayBuffer());
    } catch (error) {
      if (pause_s === null) throw new Error(`${url}: ${error.message}`, { cause: error });
      await sleep(pause_s * 1000);
    }
  }
}

async function vendorRuntime(lock) {
  const folder = join(PUBLIC, "pyodide");
  await mkdir(folder, { recursive: true });
  const wanted = new Set(lock.files.map((entry) => entry.file));
  for (const name of await readdir(folder)) {
    if (!wanted.has(name)) await rm(join(folder, name), { recursive: true });
  }
  for (const { file, sha256: expected } of lock.files) {
    const path = join(folder, file);
    const present = await readFile(path).catch(() => null);
    if (present && sha256(present) === expected) continue;
    await writeFile(path, await download(lock.source + file, expected));
  }
}

async function notices(lock) {
  const parts = [
    "This site serves the software below. The Pyodide files are unmodified: they are the ones that\n" +
      "Pyodide's release has. They contain Python, with Pyodide's patches, and the libraries listed\n" +
      "after it. The packages from npm are in the page's script and fonts. The Python packages (.whl\n" +
      "files) each contain their own licence.\n",
  ];
  for (const { name, license, source, text, sha256: expected, from, to } of lock.notices) {
    const body = excerpt((await download(text, expected)).toString(), from, to);
    parts.push(`${name}\nLicence: ${license}\nSource code: ${source}\n\n${body.trim()}\n`);
  }
  const { packages } = JSON.parse(await readFile(join(WEB, "package-lock.json"), "utf8"));
  for (const [path, { version, license, dev }] of Object.entries(packages)) {
    if (!path || dev) continue; // the site itself, and tools it doesn't ship
    const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    const body = await readFile(join(WEB, path, "LICENSE"), "utf8");
    const source = `https://www.npmjs.com/package/${name}/v/${version}`;
    parts.push(`${name} ${version}\nLicence: ${license}\nSource code: ${source}\n\n${body.trim()}\n`);
  }
  return parts.join(`\n${"=".repeat(80)}\n\n`);
}

/** The part of a source file that holds its licence, comment markers removed. */
function excerpt(text, from, to) {
  if (!from) return text;
  const start = text.indexOf(from);
  const end = text.indexOf(to, start);
  if (start < 0 || end < 0) throw new Error(`no licence between "${from}" and "${to}"`);
  return text.slice(start, end + to.length).replace(/^ \* ?/gm, "");
}

/** A zip without compression or timestamps, so the same sources always give the same bytes. */
async function zip(names) {
  const entries = [];
  const directory = [];
  let offset = 0;
  for (const name of names) {
    const data = await readFile(join(SOURCE, name));
    const path = Buffer.from(name);
    // From "version needed" to "extra length": the fields both headers share.
    const shared = Buffer.alloc(26);
    shared.writeUInt16LE(20, 0);
    shared.writeUInt16LE(0x21, 8); // 1 January 1980
    shared.writeUInt32LE(crc32(data), 10);
    shared.writeUInt32LE(data.length, 14);
    shared.writeUInt32LE(data.length, 18);
    shared.writeUInt16LE(path.length, 22);
    entries.push(Buffer.from("PK\x03\x04"), shared, path, data);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(Buffer.from("PK\x01\x02\x14\x00"), shared, tail, path);
    offset += 4 + shared.length + path.length + data.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", "latin1");
  end.writeUInt16LE(names.length, 8);
  end.writeUInt16LE(names.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...entries, central, end]);
}

async function coreFiles() {
  const names = await readdir(join(SOURCE, "graderaudit", "core"), { recursive: true });
  const core = names.filter((name) => name.endsWith(".py")).sort();
  return ["graderaudit/__init__.py", ...core.map((name) => `graderaudit/core/${name}`)];
}

const lock = JSON.parse(await readFile(join(WEB, "pyodide.lock.json"), "utf8"));
await vendorRuntime(lock);
await writeFile(join(PUBLIC, "THIRD-PARTY-NOTICES.txt"), await notices(lock));
await writeFile(join(PUBLIC, "core.zip"), await zip(await coreFiles()));
await writeFile(join(PUBLIC, "solver.zip"), await zip(SOLVER_FILES));
await writeFile(join(PUBLIC, "audit.zip"), await zip(AUDIT_FILES));
