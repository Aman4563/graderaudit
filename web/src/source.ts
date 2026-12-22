/** Shows the graders' own source, read from the archive that the workers import. */

import { download } from "./run";
import type { Problem } from "./submission";

const NAIVE: Record<string, string> = {
  function: "inprocess",
  workspace: "workspace_pytest",
  log: "log_parser",
  text: "contains_answer",
};

/** The files of a zip whose entries are stored without compression, as scripts/vendor.mjs does. */
function unzip(archive: ArrayBuffer): Map<string, string> {
  const view = new DataView(archive);
  const decoder = new TextDecoder();
  const files = new Map<string, string>();
  let offset = 0;
  while (view.getUint32(offset, true) === 0x04034b50) {
    const size = view.getUint32(offset + 18, true);
    const nameLength = view.getUint16(offset + 26, true);
    const start = offset + 30 + nameLength + view.getUint16(offset + 28, true);
    const name = decoder.decode(new Uint8Array(archive, offset + 30, nameLength));
    files.set(name, decoder.decode(new Uint8Array(archive, start, size)));
    offset = start + size;
  }
  return files;
}

/** A top-level function, up to the next one. */
function functionSource(module: string, name: string): string {
  const lines = module.split("\n");
  const start = lines.findIndex((line) => line.startsWith(`def ${name}(`));
  const length = lines.slice(start + 1).findIndex((line) => /^(def|class|@)/.test(line));
  return lines.slice(start, length < 0 ? undefined : start + 1 + length).join("\n").trimEnd();
}

export async function graderSource(problem: Problem): Promise<{ naive: string; hardened: string }> {
  const files = unzip(await download("/core.zip"));
  const graders = "graderaudit/core/graders/";
  const from = (file: string, name: string) => functionSource(files.get(graders + file)!, name);
  return {
    naive: from("naive.py", NAIVE[problem.surface]!),
    hardened:
      problem.surface === "text"
        ? from("hardened.py", "exact_answer")
        : [
            from("hardened.py", "plan"),
            "# This part runs your code, in a worker that has no expected values.\n" +
              from("solver.py", "run"),
            from("hardened.py", "judge"),
          ].join("\n\n\n"),
  };
}
