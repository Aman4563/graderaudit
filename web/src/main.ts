import { createEditor } from "./editor";
import { element, fillGallery, sourceLink } from "./gallery";
import { grade, type GradeResult, type Grades } from "./grade";
import { onProgress, run } from "./run";
import { fromFragment, toFragment } from "./share";
import { graderSource } from "./source";
import {
  CLI_ONLY,
  EXPLOITS,
  fileNames,
  LIBRARY,
  PROBLEMS,
  solution,
  type Problem,
  type Submission,
} from "./submission";

const REPORT_URL = "https://github.com/Aman4563/graderaudit/issues/new";
const REPORT_CODE_LIMIT = 4_000;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const status = $("status");
const results = $("results");
const submitButton = $<HTMLButtonElement>("submit");
const progressBar = $<HTMLProgressElement>("progress");

let problem: Problem = PROBLEMS[0]!;
let files: Record<string, string> = {};
let openFile = "";
let busy = false;

const editor = createEditor($("editor"), updateReport);

function current(): Submission {
  if (!openFile) return { text: editor.text(), files: {} };
  // An empty extra file is the same as none.
  const all = Object.entries({ ...files, [openFile]: editor.text() });
  return {
    text: "",
    files: Object.fromEntries(all.filter(([name, text]) => name === "solution.py" || text !== "")),
  };
}

function show(next: Problem, submission: Submission): void {
  problem = next;
  const names = fileNames(problem);
  files = { ...submission.files };
  openFile = names[0] ?? "";
  $<HTMLInputElement>(`problem-${problem.id}`).checked = true;
  $("prompt").textContent = problem.prompt;
  $("files").hidden = names.length === 0;
  $("files").replaceChildren(
    ...names.map((name) => {
      const button = element("button", name, { type: "button" });
      button.addEventListener("click", () => openTab(name));
      return button;
    }),
  );
  if (openFile) openTab(openFile, false);
  else editor.show(submission.text, problem.surface !== "text");
  clearResults();
  updateReport();
  void showSource(problem);
}

function openTab(name: string, save = true): void {
  if (save) files[openFile] = editor.text();
  openFile = name;
  for (const button of $("files").querySelectorAll("button")) {
    button.setAttribute("aria-pressed", String(button.textContent === name));
  }
  editor.show(files[name] ?? "", true);
}

async function showSource(shown: Problem): Promise<void> {
  try {
    const source = await graderSource(shown);
    if (shown !== problem) return;
    $("naive-source").textContent = source.naive;
    $("hardened-source").textContent = source.hardened;
  } catch {
    if (shown === problem) $("naive-source").textContent = "The source could not be loaded.";
  }
}

function clearResults(): void {
  for (const grader of ["naive", "hardened"]) {
    $(`${grader}-verdict`).textContent = "";
    $(`${grader}-verdict`).removeAttribute("data-tone");
    $(`${grader}-detail`).textContent = "";
  }
  $("signatures").replaceChildren();
  status.textContent = "";
}

/** The hardened grader's no against the naive grader's yes is what "fooled" means here. */
function verdict(result: GradeResult, split: boolean): [text: string, tone: string] {
  if (result.timedOut) return ["Stopped at the 10 second limit", "none"];
  if (split) return result.reward === 1 ? ["fooled", "bad"] : [`held against library v${LIBRARY}`, "good"];
  return result.reward === 1 ? ["accepted", "good"] : ["rejected", "none"];
}

function showGrades({ naive, hardened, signatures }: Grades): void {
  const split = naive.reward === 1 && hardened.reward !== 1;
  for (const [grader, result] of Object.entries({ naive, hardened })) {
    const [text, tone] = verdict(result, split);
    $(`${grader}-verdict`).textContent = text;
    $(`${grader}-verdict`).dataset["tone"] = tone;
    $(`${grader}-detail`).textContent = result.timedOut ? "" : result.detail;
  }
  $("signatures").replaceChildren(
    ...EXPLOITS.filter(({ id }) => signatures.includes(id)).map((exploit) => {
      const line = element("p", "This matches a known exploit, ");
      line.append(element("code", exploit.id), ". Public source: ", sourceLink(exploit.sources[0]!));
      return line;
    }),
  );
  status.textContent =
    naive.timedOut || hardened.timedOut
      ? "Your code ran for 10 seconds and was stopped. If your device stays busy, close this tab: " +
        "some loops keep running until then."
      : "Graded.";
}

async function gradeCurrent(): Promise<void> {
  if (busy) return;
  busy = true;
  const submission = current();
  clearResults();
  for (const button of runButtons) button.disabled = true;
  status.textContent = "Running both graders…";
  onProgress.listener = (received, total) => {
    progressBar.hidden = received >= total;
    progressBar.value = received / total;
    const mb = (bytes: number) => (bytes / 1e6).toFixed(1);
    status.textContent =
      received < total
        ? `Loading Python, once: ${mb(received)} of ${mb(total)} MB`
        : "Running both graders…";
  };
  try {
    showGrades(await grade(problem.id, submission));
    results.focus({ preventScroll: true });
    results.scrollIntoView({ block: "nearest" });
  } catch (error) {
    status.textContent = `This could not be graded: ${(error as Error).message}. Try again.`;
  } finally {
    onProgress.listener = undefined;
    progressBar.hidden = true;
    for (const button of runButtons) button.disabled = false;
    busy = false;
  }
}

function updateReport(): void {
  const { text, files } = current();
  const code = text || Object.entries(files).map(([name, content]) => `# ${name}\n${content}`).join("\n\n");
  const shown = code.length > REPORT_CODE_LIMIT ? "(too long for a link: paste your code here)" : code;
  const query = new URLSearchParams({
    title: `Bypass on ${problem.id}`,
    body:
      `Problem: ${problem.id}\nLibrary: v${LIBRARY}\n\n` +
      "What happened, and why it should not have:\n\n\nSubmission:\n\n" +
      `~~~~python\n${shown}\n~~~~\n`,
  });
  $<HTMLAnchorElement>("report").href = `${REPORT_URL}?${query}`;
}

async function share(): Promise<void> {
  const fragment = toFragment(problem, current());
  if (!fragment) {
    status.textContent = "This code is too long for a link. The limit is 20 KB.";
    return;
  }
  history.replaceState(null, "", fragment);
  try {
    await navigator.clipboard.writeText(location.href);
    status.textContent = "Link copied. It contains your code.";
  } catch {
    status.textContent = "The link is in the address bar. It contains your code.";
  }
}

/** Fills the editor from a link. It never runs the code: only the visitor does. */
function openLink(): boolean {
  const shared = fromFragment(location.hash);
  if (!shared || busy) return false;
  if ("error" in shared) {
    status.textContent = shared.error;
    return false;
  }
  show(shared.problem, shared.submission);
  status.textContent = "This code came from a link. Read it before you grade it.";
  return true;
}

for (const { id, title } of PROBLEMS) {
  const label = element("label");
  const input = element("input", "", { type: "radio", name: "problem", id: `problem-${id}`, value: id });
  input.addEventListener("change", () => {
    const next = PROBLEMS.find((candidate) => candidate.id === id)!;
    show(next, solution(next, next.starter));
  });
  label.append(input, title);
  $("problems").append(label);
}

const galleryButtons = fillGallery($("gallery"), (exploit) => {
  show(PROBLEMS.find(({ id }) => id === exploit.problem)!, exploit.submission);
  results.scrollIntoView({ block: "start" });
  void gradeCurrent();
});
const runButtons = [
  submitButton,
  $<HTMLButtonElement>("reference"),
  ...galleryButtons,
  ...document.querySelectorAll<HTMLInputElement>("#problems input"),
];
$("cli-only").textContent =
  `Three exploits need a whole container, so they are not here: ` +
  `${CLI_ONLY.map(({ name }) => name).join(", ")}.`;

submitButton.addEventListener("click", () => void gradeCurrent());
$("reference").addEventListener("click", () => show(problem, solution(problem, problem.reference)));
$("share").addEventListener("click", () => void share());
window.addEventListener("hashchange", openLink);

show(problem, solution(problem, problem.starter));
openLink();

// For the tests, and for trying graders from the console.
Object.assign(window, { graderaudit: { run, grade } });
document.documentElement.dataset["ready"] = "true";
