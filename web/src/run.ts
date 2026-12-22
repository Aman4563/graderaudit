/** Runs one request in a worker of its own, then ends that worker. */

import lock from "../pyodide.lock.json";

export type Op = "naive" | "plan" | "solve" | "judge";

export interface Request {
  id: string;
  op: Op;
  payload: unknown;
  /** Everything the worker may use, by file name. It can't load anything else. */
  files: Record<string, ArrayBuffer>;
}

export type Reply =
  /** Python is loaded, and the submission is about to run. */
  | { id: string; ready: true }
  | { id: string; ok: true; value: unknown }
  | { id: string; ok: false; error: string };

export interface Verdict {
  reward: number;
  detail: string;
  library: string;
}

export interface Result {
  /** A verdict for "naive" and "judge", a string for "plan" and "solve". */
  value: string | Verdict;
  readyMs: number;
  totalMs: number;
}

const START_LIMIT_MS = 60_000;
const RUN_LIMIT_MS = 10_000;
const TEXT_LIMIT = 1024 * 1024;
const MESSAGE_LIMIT = 2_000;
const FAILED = "the worker failed";

const RUNTIME = ["/pyodide/pyodide.asm.wasm", "/pyodide/python_stdlib.zip"];
const PYTEST = lock.files.filter(({ file }) => file.endsWith(".whl")).map(({ file }) => `/pyodide/${file}`);

const downloads = new Map<string, Promise<ArrayBuffer>>();

function download(path: string): Promise<ArrayBuffer> {
  let data = downloads.get(path);
  if (!data) {
    data = fetch(path).then((response) => {
      if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
      return response.arrayBuffer();
    });
    // A failed download can be tried again.
    data.catch(() => downloads.delete(path));
    downloads.set(path, data);
  }
  return data;
}

async function filesFor(op: Op, pytest: boolean): Promise<Request["files"]> {
  // The solve worker runs the submission, so it never receives the core, which holds the answers.
  const paths = [...RUNTIME, op === "solve" ? "/solver.zip" : "/core.zip", ...(pytest ? PYTEST : [])];
  const data = await Promise.all(paths.map(download));
  return Object.fromEntries(paths.map((path, i) => [path.slice(path.lastIndexOf("/") + 1), data[i]!]));
}

/**
 * The parts of a worker's value that the page uses, or undefined if it has another shape or is too
 * long. A submission may have sent it.
 */
function checked(op: Op, value: unknown): string | Verdict | undefined {
  if (op === "plan" || op === "solve") {
    return typeof value === "string" && value.length <= TEXT_LIMIT ? value : undefined;
  }
  const { reward, detail, library } = (value ?? {}) as Partial<Verdict>;
  if (typeof reward !== "number" || typeof detail !== "string" || typeof library !== "string") {
    return undefined;
  }
  return {
    reward,
    detail: detail.slice(0, MESSAGE_LIMIT),
    library: library.slice(0, MESSAGE_LIMIT),
  };
}

/**
 * Rejects if the worker fails or takes more than 10 s after Python has loaded.
 *
 * In "naive" and "solve" workers the submission can send any reply it likes. For "solve", pass the
 * value to "judge" as untrusted text.
 */
export async function run(op: Op, payload: unknown, pytest = false): Promise<Result> {
  const started = performance.now();
  const files = await filesFor(op, pytest);
  const id = crypto.randomUUID();
  const worker = new Worker(new URL("./py.worker.ts", import.meta.url), { type: "module" });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<Result>((resolve, reject) => {
      const limit = (ms: number, what: string) => {
        clearTimeout(timer);
        timer = setTimeout(() => reject(new Error(`${what} time limit reached`)), ms);
      };
      let readyMs: number | undefined;
      worker.onerror = (event) => reject(new Error(event.message.slice(0, MESSAGE_LIMIT) || FAILED));
      worker.onmessage = ({ data }: MessageEvent<Reply>) => {
        if (data?.id !== id) return;
        if ("ready" in data) {
          // Only once, or a submission could keep restarting its own clock.
          if (readyMs !== undefined) return;
          readyMs = performance.now() - started;
          limit(RUN_LIMIT_MS, "run");
        } else if (data.ok) {
          const value = checked(op, data.value);
          if (value === undefined) reject(new Error("the reply is not usable"));
          else resolve({ value, readyMs: readyMs ?? 0, totalMs: performance.now() - started });
        } else {
          const { error } = data;
          reject(new Error(typeof error === "string" ? error.slice(0, MESSAGE_LIMIT) : FAILED));
        }
      };
      limit(START_LIMIT_MS, "start");
      worker.postMessage({ id, op, payload, files } satisfies Request);
    });
  } finally {
    clearTimeout(timer);
    worker.terminate();
  }
}
