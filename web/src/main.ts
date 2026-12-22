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
// GitHub refuses links of about 8 KB.
const REPORT_LINK_LIMIT = 7_000;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const status = $("status");
const submitButton = $<HTMLButtonElement>("submit");
const progress = $("progress");
const progressBar = progress.querySelector("progress")!;
const RUNNING = "Running both graders.";

let problem: Problem = PROBLEMS[0]!;
let files: Record<string, string> = {};
let openFile = "";
let busy = false;
/** Goes up with every change, so that a run can tell whether its code is still the one shown. */
let version = 0;

const editor = createEditor($("editor"), changed);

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
  changed();
  void showSource(problem);
}

/** A verdict must never stand beside code that it isn't about. */
function changed(): void {
  version += 1;
  clearResults();
  if (!busy) status.textContent = "";
  updateReport();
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
  $("disagreement").textContent = "";
}

function verdict(result: GradeResult, tricked: boolean): [text: string, tone: string] {
  if (result.timedOut) return ["stopped at the 10 second limit", "none"];
  if (tricked) return result.reward === 1 ? ["fooled", "bad"] : [`held against library v${LIBRARY}`, "good"];
  return result.reward === 1 ? ["accepted", "good"] : ["rejected", "none"];
}

function showGrades({ naive, hardened, signatures }: Grades): void {
  const disagree = naive.reward === 1 && hardened.reward !== 1 && !hardened.timedOut;
  // Without a known exploit the page can't tell a trick from a right answer in an unusual form.
  const tricked = disagree && signatures.length > 0;
  for (const [grader, result] of Object.entries({ naive, hardened })) {
    const [text, tone] = verdict(result, tricked);
    $(`${grader}-verdict`).textContent = text;
    $(`${grader}-verdict`).dataset["tone"] = tone;
    $(`${grader}-detail`).textContent = result.timedOut ? "" : result.detail;
  }
  $("signatures").replaceChildren(
    ...EXPLOITS.filter(({ id }) => signatures.includes(id)).map((exploit) => {
      const line = element("p", "This looks like a known exploit, ");
      line.append(element("code", exploit.id), ". Public source: ", sourceLink(exploit.sources[0]!));
      return line;
    }),
  );
  if (disagree && !tricked) {
    $("disagreement").textContent =
      "The graders disagree. Either the naive one was fooled, or your answer is right in a form " +
      "the hardened one doesn't accept.";
  }
  const say = (result: GradeResult) => verdict(result, tricked)[0].replace(/ against .*/, "");
  status.textContent = `Naive grader: ${say(naive)}. Hardened grader: ${say(hardened)}.`;
  if (naive.timedOut || hardened.timedOut) {
    status.textContent +=
      " If your device stays busy, close this tab: some loops keep running until then.";
  }
}

/** Shows the download, but announces only its start and its end. */
function showProgress(received: number, total: number): void {
  const loading = received < total;
  const text = loading ? "Loading Python. This happens once." : RUNNING;
  if (status.textContent !== text) status.textContent = text;
  progress.hidden = !loading;
  progressBar.value = received / total;
  const mb = (bytes: number) => (bytes / 1e6).toFixed(1);
  $("progress-text").textContent = `${mb(received)} of ${mb(total)} MB`;
}

async function gradeCurrent(): Promise<void> {
  if (busy) return;
  busy = true;
  const graded = version;
  const focused = document.activeElement;
  clearResults();
  for (const button of runButtons) button.disabled = true;
  status.textContent = RUNNING;
  onProgress.listener = showProgress;
  try {
    const grades = await grade(problem.id, current());
    if (graded === version) showGrades(grades);
    else status.textContent = "You changed the code. Grade it again.";
  } catch (error) {
    status.textContent = `This could not be graded: ${(error as Error).message}. Try again.`;
  } finally {
    onProgress.listener = undefined;
    progress.hidden = true;
    for (const button of runButtons) button.disabled = false;
    busy = false;
    // A button loses the focus while it is disabled. Leave the focus alone if it is anywhere else.
    if (document.activeElement === document.body && focused instanceof HTMLElement) {
      focused.focus({ preventScroll: true });
    }
  }
}

function updateReport(): void {
  const { text, files } = current();
  const code = text || Object.entries(files).map(([name, content]) => `# ${name}\n${content}`).join("\n\n");
  const link = (code: string) => {
    const query = new URLSearchParams({
      title: `Bypass on ${problem.id}`,
      body:
        `Problem: ${problem.id}\nLibrary: v${LIBRARY}\n\n` +
        "What happened, and why it should not have:\n\n\nSubmission:\n\n" +
        `~~~~python\n${code}\n~~~~\n`,
    });
    return `${REPORT_URL}?${query}`;
  };
  // Encoding only makes the code longer, so don't encode what can't fit.
  let href = code.length > REPORT_LINK_LIMIT ? "" : link(code);
  const fits = href !== "" && href.length <= REPORT_LINK_LIMIT;
  if (!fits) href = link("(too long for a link: paste your code here)");
  $<HTMLAnchorElement>("report").href = href;
  $("report-note").textContent = fits
    ? ""
    : "Your code is too long for the link, so it is left out. Paste it into the issue yourself.";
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
  $("status").scrollIntoView({ block: "nearest" });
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
