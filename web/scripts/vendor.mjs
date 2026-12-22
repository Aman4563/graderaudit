// Puts everything the workers load into public/: the pinned Python runtime, and this repository's core.
import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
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

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

async function download(url, expected) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const data = Buffer.from(await response.arrayBuffer());
  if (sha256(data) !== expected) throw new Error(`${url}: sha256 does not match the lock file`);
  return data;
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
    "This site serves the software below, unmodified. The pytest packages (.whl files) each contain\n" +
      "their own licence.\n",
  ];
  for (const { name, license, source, text, sha256: expected } of lock.notices) {
    const body = (await download(text, expected)).toString();
    parts.push(`${name}\nLicence: ${license}\nSource code: ${source}\n\n${body.trim()}\n`);
  }
  return parts.join(`\n${"=".repeat(80)}\n\n`);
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
