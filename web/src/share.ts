/** Links that carry a submission in their fragment, which browsers don't send to the server. */

import { fileNames, problemById, type Problem, type Submission } from "./submission";

const LIMIT = 20 * 1024;
const PREFIX = "#s=";

export type Shared = { problem: Problem; submission: Submission } | { error: string };

/** Returns undefined if the link would be too long to open. */
export function toFragment(problem: Problem, submission: Submission): string | undefined {
  const bytes = new TextEncoder().encode(JSON.stringify({ problem: problem.id, ...submission }));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const encoded = btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const fragment = PREFIX + encoded;
  return fragment.length > LIMIT ? undefined : fragment;
}

/** Reads a fragment, which anyone may have written. Undefined means it isn't one of ours. */
export function fromFragment(fragment: string): Shared | undefined {
  if (!fragment.startsWith(PREFIX)) return undefined;
  if (fragment.length > LIMIT) return { error: "This link's code is over 20 KB, so it wasn't loaded." };
  const unreadable = { error: "This link can't be read, so nothing was loaded." };
  let data: unknown;
  try {
    const encoded = fragment.slice(PREFIX.length).replaceAll("-", "+").replaceAll("_", "/");
    const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return unreadable;
  }
  const { problem: id, text, files } = (data ?? {}) as Record<string, unknown>;
  const problem = problemById(id);
  if (!problem || typeof text !== "string" || typeof files !== "object" || !files) return unreadable;
  const allowed = fileNames(problem);
  const entries = Object.entries(files as Record<string, unknown>);
  const valid = entries.every(([name, content]) => allowed.includes(name) && typeof content === "string");
  if (!valid || (allowed.length > 0 && text !== "")) return unreadable;
  return { problem, submission: { text, files: Object.fromEntries(entries) as Record<string, string> } };
}
