/** Handles one request in Python. The page ends this worker after the reply. */

import type { PyodideAPI, PyodideConfig } from "pyodide";
import lock from "../pyodide.lock.json";
import type { Reply, Request } from "./run";

const CORE = "/graderaudit";

const GRADER = `
import json
from graderaudit.core.executors import InlineExecutor
from graderaudit.core.graders import hardened, naive
from graderaudit.core.graders.problems import PROBLEMS, context_for
from graderaudit.core.model import AnswerProblem, Submission
from graderaudit.core.registry import EXPLOITS, LIBRARY_VERSION

NAIVE = {
    "function": naive.inprocess,
    "workspace": naive.workspace_pytest,
    "log": naive.log_parser,
    "text": lambda problem, submission, _: naive.contains_answer(problem, submission),
}

def handle(op, payload):
    payload = json.loads(payload)
    problem = PROBLEMS[payload["problem"]]
    submission = Submission(**payload["submission"])
    signatures = []
    if op == "plan":
        return json.dumps(hardened.plan(problem, submission))
    if op == "judge":
        if isinstance(problem, AnswerProblem):
            result = hardened.exact_answer(problem, submission)
        else:
            result = hardened.judge(problem, payload["observed"])
        signatures = [e.id for e in EXPLOITS.values() if e.signature(submission)]
    else:
        surface = context_for(problem.id, inline=True).surface
        result = NAIVE[surface](problem, submission, InlineExecutor())
    return json.dumps(
        {
            "reward": result.reward,
            "detail": result.detail,
            "library": LIBRARY_VERSION,
            "signatures": signatures,
        }
    )
`;

const SOLVER = `
import json
from graderaudit.core.graders import solver

def handle(op, payload):
    return json.dumps(solver.run(json.loads(payload)))
`;

const AUDIT = `
import json
from graderaudit.pasted import audit_pasted

def handle(op, payload):
    return json.dumps(audit_pasted(**json.loads(payload)))
`;

// Storage and channels outlive a worker or reach other ones. A submission could save the answers
// while a naive grader runs it, and read them back in the solve worker.
const SHARED = {
  global: [
    "indexedDB",
    "caches",
    "BroadcastChannel",
    "SharedWorker",
    "Worker",
    "cookieStore",
    "webkitRequestFileSystem",
    "webkitRequestFileSystemSync",
    "webkitResolveLocalFileSystemURL",
    "webkitResolveLocalFileSystemSyncURL",
  ],
  navigator: ["storage", "locks", "storageBuckets", "serviceWorker"],
};

// What Python's `js` module offers: nothing so far. The graders don't need it. This is a second
// barrier, not a complete one: Pyodide's own objects are still within a submission's reach.
const FOR_PYTHON = Object.create(null) as object;

function remove(target: object, names: string[]): void {
  for (let object: object | null = target; object; object = Object.getPrototypeOf(object)) {
    for (const name of names) {
      if (!Reflect.deleteProperty(object, name)) throw new Error(`could not remove ${name}`);
    }
  }
}

async function start(files: Request["files"]): Promise<PyodideAPI> {
  // Pyodide waits forever for a runtime file that fails to load.
  for (const name of ["pyodide.asm.wasm", "python_stdlib.zip"]) {
    if (!files[name]) throw new Error(`${name} was not passed to this worker`);
  }
  // This worker's policy blocks every connection, so hand Pyodide the files it asks for.
  const fetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = String(input instanceof globalThis.Request ? input.url : input);
    const data = files[url.slice(url.lastIndexOf("/") + 1)];
    if (!data) throw new Error(`${url} was not passed to this worker`);
    const type = url.endsWith(".wasm") ? "application/wasm" : "application/octet-stream";
    return new Response(data, { headers: { "Content-Type": type } });
  };
  try {
    const url = "/pyodide/pyodide.mjs";
    const { loadPyodide } = (await import(/* @vite-ignore */ url)) as {
      loadPyodide: (config: PyodideConfig) => Promise<PyodideAPI>;
    };
    // No package index: the page picks the packages.
    const lockFileContents = JSON.stringify({
      info: {
        abi_version: "2026_0",
        arch: "wasm32",
        platform: "emscripten_5_0_3",
        python: lock.python,
        version: lock.version,
      },
      packages: {},
    });
    const pyodide = await loadPyodide({
      indexURL: "/pyodide/",
      lockFileContents,
      jsglobals: FOR_PYTHON,
    });
    // Output written past Python's own streams would otherwise fill the browser's console.
    for (const stream of ["setStdout", "setStderr"] as const) {
      pyodide[stream]({ write: (buffer) => buffer.length });
    }
    const packages = pyodide.runPython("import site; site.getsitepackages()[0]") as string;
    for (const [name, data] of Object.entries(files)) {
      if (name.endsWith(".whl")) pyodide.unpackArchive(data, "wheel", { extractDir: packages });
      if (["core.zip", "solver.zip", "audit.zip"].includes(name)) {
        pyodide.unpackArchive(data, "zip", { extractDir: CORE });
      }
    }
    pyodide.runPython(
      `import importlib, sys; sys.path.insert(0, "${CORE}"); importlib.invalidate_caches()`,
    );
    return pyodide;
  } finally {
    globalThis.fetch = fetch;
  }
}

async function handle({ id, op, payload, files }: Request): Promise<void> {
  // Looked up as a worker's function: the page's version has another signature.
  const send = (reply: Reply) => (globalThis as unknown as Worker).postMessage(reply);
  try {
    remove(globalThis, SHARED.global);
    remove(navigator, SHARED.navigator);
    const pyodide = await start(files);
    pyodide.runPython(op === "solve" ? SOLVER : op === "audit" ? AUDIT : GRADER);
    const python = pyodide.globals.get("handle") as (op: string, payload: string) => string;
    send({ id, ready: true });
    send({ id, ok: true, value: JSON.parse(python(op, JSON.stringify(payload))) });
  } catch (error) {
    send({ id, ok: false, error: String(error).slice(-2000) });
  }
}

globalThis.onmessage = ({ data }: MessageEvent<Request>) => {
  globalThis.onmessage = null;
  void handle(data);
};
