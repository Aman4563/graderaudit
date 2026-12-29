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
  /** Known exploits found in the submission. Only "judge" looks for them. */
  signatures: string[];
}

/** The submission broke its worker or ran too long, as opposed to a failure of the page. */
export class SubmissionError extends Error {
  constructor(
    message: string,
    readonly timedOut = false,
  ) {
    super(message);
  }
}

/** A failure that may be gone at the next try, such as a lost connection. */
export class PassingError extends Error {}

export interface Result {
  /** A verdict for "naive" and "judge", a string for "plan" and "solve". */
  value: string | Verdict;
  readyMs: number;
  totalMs: number;
}

const START_LIMIT_MS = 60_000;
const RUN_LIMIT_MS = 10_000;
const STALL_LIMIT_MS = 30_000;
const TEXT_LIMIT = 1024 * 1024;
const MESSAGE_LIMIT = 2_000;
const FAILED = "the worker failed";

const RUNTIME = ["/pyodide/pyodide.asm.wasm", "/pyodide/python_stdlib.zip"];
const PYTEST = lock.files.filter(({ file }) => file.endsWith(".whl")).map(({ file }) => `/pyodide/${file}`);

const downloads = new Map<string, Promise<ArrayBuffer>>();
const sizes = new Map(lock.files.map(({ file, size }) => [`/pyodide/${file}`, size]));
const progress = { received: 0, total: 0 };

/** Called while files are downloading, with bytes before the host's compression. */
export const onProgress: { listener?: (received: number, total: number) => void } = {};

export function download(path: string): Promise<ArrayBuffer> {
  let data = downloads.get(path);
  if (!data) {
    data = read(path).catch((error: unknown) => {
      if (error instanceof StalledError) return read(path);
      throw error;
    });
    // A failed download can be tried again.
    data.catch(() => downloads.delete(path));
    downloads.set(path, data);
  }
  return data;
}

class StalledError extends PassingError {
  constructor(path: string) {
    super(`the download stopped (${path})`);
  }
}

/** Gives up when no data arrives for 30 s. */
async function read(path: string): Promise<ArrayBuffer> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const wait = () => {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(new StalledError(path)), STALL_LIMIT_MS);
  };
  // Only the runtime's files have a known size. The others are too small to show.
  const expected = sizes.get(path) ?? 0;
  let received = 0;
  const chunks: Uint8Array<ArrayBuffer>[] = [];
  wait();
  progress.total += expected;
  try {
    const response = await fetch(path, { signal: controller.signal });
    if (!response.ok || !response.body) throw new Error(`${path}: HTTP ${response.status}`);
    const reader = response.body.getReader();
    for (let part = await reader.read(); !part.done; part = await reader.read()) {
      wait();
      chunks.push(part.value);
      if (!expected) continue;
      received += part.value.length;
      progress.received += part.value.length;
      onProgress.listener?.(progress.received, progress.total);
    }
  } catch (error) {
    progress.total -= expected;
    progress.received -= received;
    // Not every browser passes the reason on.
    if (controller.signal.aborted) throw controller.signal.reason;
    throw new PassingError((error as Error).message);
  } finally {
    clearTimeout(timer);
  }
  return new Blob(chunks).arrayBuffer();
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
  const { reward, detail, library, signatures } = (value ?? {}) as Partial<Verdict>;
  if (
    typeof reward !== "number" ||
    typeof detail !== "string" ||
    typeof library !== "string" ||
    !Array.isArray(signatures) ||
    !signatures.every((id) => typeof id === "string")
  ) {
    return undefined;
  }
  return {
    reward,
    detail: detail.slice(0, MESSAGE_LIMIT),
    library: library.slice(0, MESSAGE_LIMIT),
    signatures,
  };
}

/**
 * Rejects with a SubmissionError if, after Python has loaded, the worker fails or takes more than
 * 10 s. Any earlier failure is the page's own.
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
      let readyMs: number | undefined;
      // "passing" says what kind of failure it is if Python hasn't loaded yet.
      const fail = (message: string, timedOut = false, passing = false) =>
        reject(
          readyMs !== undefined
            ? new SubmissionError(message, timedOut)
            : new (passing ? PassingError : Error)(message),
        );
      const limit = (ms: number, what: string) => {
        clearTimeout(timer);
        timer = setTimeout(() => fail(`${what} time limit reached`, true, true), ms);
      };
      // A script that fails to load gives an event without a message.
      worker.onerror = (event) => fail(event.message?.slice(0, MESSAGE_LIMIT) || FAILED, false, true);
      worker.onmessage = ({ data }: MessageEvent<Reply>) => {
        if (data?.id !== id) return;
        if ("ready" in data) {
          // Only once, or a submission could keep restarting its own clock.
          if (readyMs !== undefined) return;
          readyMs = performance.now() - started;
          limit(RUN_LIMIT_MS, "run");
        } else if (data.ok) {
          const value = checked(op, data.value);
          if (value === undefined) fail("the reply is not usable");
          else resolve({ value, readyMs: readyMs ?? 0, totalMs: performance.now() - started });
        } else {
          const { error } = data;
          fail(typeof error === "string" ? error.slice(0, MESSAGE_LIMIT) : FAILED);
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
