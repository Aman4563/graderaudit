import { createEditor } from "./editor";
import { element, explain, fillGallery, sourceLink } from "./gallery";
import { grade, type GradeResult, type Grades } from "./grade";
import { onProgress, PassingError, run } from "./run";
import { fromFragment, toFragment } from "./share";
import { graderSource } from "./source";
import {
  CLI_ONLY,
  EXPLOITS,
  fileNames,
  LIBRARY,
  PROBLEMS,
  solution,
  type Exploit,
  type Problem,
  type Submission,
} from "./submission";
import { testOwnGrader } from "./yours";

const REPORT_URL = "https://github.com/Aman4563/graderaudit/issues/new";
// GitHub refuses links of about 8 KB.
const REPORT_LINK_LIMIT = 7_000;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const status = $("status");
const submitButton = $<HTMLButtonElement>("submit");
const RUNNING = "Running both graders.";
const STILL_BUSY =
  "If your device stays busy, close this tab: some loops keep running until then.";

let problem: Problem = PROBLEMS[0]!;
let files: Record<string, string> = {};
let openFile = "";
const galleryButtons = fillGallery($("gallery"), (exploit) => {
  showExploit(exploit);
  void gradeCurrent();
});

let busy = false;
/** Goes up with every change, so that a run can tell whether its code is still the one shown. */
let version = 0;
/** Where the code came from, to say once it is edited. */
let origin = "";

const editor = createEditor($("editor"), "Your submission", edited);

function current(): Submission {
  if (!openFile) return { text: editor.text(), files: {} };
  // An empty extra file is the same as none.
  const all = Object.entries({ ...files, [openFile]: editor.text() });
  return {
    text: "",
    files: Object.fromEntries(all.filter(([name, text]) => name === "solution.py" || text !== "")),
  };
}

function tell(message: string): void {
  status.classList.remove("hidden");
  status.textContent = message;
}

/** Says what the editor holds: the task, and the trick or what else it started from. */
function describe(exploit: Exploit | undefined, start: string): void {
  const task = element("p");
  task.append(element("strong", "Task"), ` ${problem.prompt}`);
  const code = element("p", "", { id: "origin" });
  code.append(element("strong", exploit ? "Trick" : "Code"), ` ${exploit ? `Does none of the work. ${exploit.plain}` : start}`);
  $("about").replaceChildren(task, code);
  $("explanation").replaceChildren(...(exploit ? [explain(exploit)] : []));
  for (const button of galleryButtons) {
    button.setAttribute("aria-current", String(button.dataset["exploit"] === exploit?.id));
  }
}

interface Start {
  exploit?: Exploit;
  /** What to say about the code until it is edited, and from then on. */
  before?: string;
  after?: string;
}

function show(
  next: Problem,
  submission: Submission,
  { exploit, before = "Write a solution, or a trick that passes without one.", after = "Your own." }: Start = {},
): void {
  problem = next;
  origin = after;
  const names = fileNames(problem);
  files = { ...submission.files };
  openFile = names[0] ?? "";
  $<HTMLInputElement>(`problem-${problem.id}`).checked = true;
  describe(exploit, before);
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
  if (!busy) tell("");
  updateReport();
}

/** The visitor typed, so the code may no longer do what the page said about it. */
function edited(): void {
  changed();
  const current = galleryButtons.find((button) => button.getAttribute("aria-current") === "true");
  current?.setAttribute("aria-current", "false");
  $("origin").replaceChildren(element("strong", "Code"), ` ${origin}`);
}

function showExploit(exploit: Exploit): void {
  show(PROBLEMS.find(({ id }) => id === exploit.problem)!, exploit.submission, {
    exploit,
    after: `Started from the trick “${exploit.name}”.`,
  });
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
    $(grader).removeAttribute("data-tone");
    $(grader).removeAttribute("data-track");
    $(`${grader}-verdict`).replaceChildren(element("small", "not run yet"));
    $(`${grader}-detail`).textContent = "";
    $(`${grader}-marks`).textContent = "";
  }
  $("naive-reason").textContent = "Written the obvious way.";
  $("hardened-reason").textContent = "Written to resist these tricks.";
  $("signatures").replaceChildren();
  $("disagreement").textContent = "";
}

function verdict(result: GradeResult, tricked: boolean, agree = false): [text: string, tone: string] {
  if (result.timedOut) return ["stopped at the 10 second limit", "none"];
  if (tricked) return result.reward === 1 ? ["fooled", "bad"] : [`held against library v${LIBRARY}`, "good"];
  return result.reward === 1 ? ["accepted", agree ? "good" : "none"] : ["rejected", "none"];
}

/** How the drive ends that is drawn over the verdict: through the wall, past the open gate, or in front of it. */
function track({ reward, timedOut }: GradeResult, tone: string): string {
  if (timedOut) return "idle";
  if (reward !== 1) return "stopped";
  return tone === "bad" ? "broken" : "open";
}

/** What the grader said, or why it had nothing to grade. */
function detail({ timedOut, stopped, detail }: GradeResult): string {
  if (timedOut) return "";
  return stopped ? `The code stopped its worker: ${detail}` : `Its own message: ${detail}`;
}

/** The exploit's own sentences, if its code is unchanged. */
function reason(grader: "naive" | "hardened", result: GradeResult, exploit?: Exploit): string {
  if (exploit) return exploit[grader];
  if (result.timedOut) return "The code never finished.";
  if (grader === "naive") {
    return result.reward === 1 ? "Its check passed." : "Its check failed.";
  }
  return result.reward === 1
    ? "Every answer is right."
    : "It didn't get the right answers in the form it accepts.";
}

/** On a small screen, brings the code and both verdicts together, unless the visitor is typing. */
function keepInView(): void {
  const { top } = $("editor").getBoundingClientRect();
  const { bottom } = $("results").getBoundingClientRect();
  if ((top < 0 || bottom > innerHeight) && document.activeElement?.id !== "editor") {
    $("editor").scrollIntoView({ block: "start" });
  }
}

function showGrades({ naive, hardened, signatures }: Grades): void {
  const disagree = naive.reward === 1 && hardened.reward !== 1 && !hardened.timedOut;
  // Without a known exploit the page can't tell a trick from a right answer in an unusual form.
  const tricked = disagree && signatures.length > 0;
  const matches = EXPLOITS.filter(({ id }) => signatures.includes(id));
  // Its sentences were written for this exact code.
  const loaded = galleryButtons.find((button) => button.getAttribute("aria-current") === "true");
  const only = tricked ? matches.find(({ id }) => id === loaded?.dataset["exploit"]) : undefined;
  for (const [grader, result] of [["naive", naive], ["hardened", hardened]] as const) {
    const [text, tone] = verdict(result, tricked, naive.reward === hardened.reward);
    $(grader).dataset["tone"] = tone;
    $(grader).dataset["track"] = track(result, tone);
    const [word = "", ...rest] = text.split(" ");
    $(`${grader}-verdict`).replaceChildren(word, element("small", rest.map((part) => ` ${part}`).join("")));
    $(`${grader}-marks`).textContent = result.reward === 1 ? "Gave full marks" : "Gave no marks";
    $(`${grader}-reason`).textContent = reason(grader, result, only);
    $(`${grader}-detail`).textContent = detail(result);
  }
  $("signatures").replaceChildren(
    ...matches.map((exploit) => {
      const line = element("p", "This looks like a known exploit, ");
      line.append(element("code", exploit.id), ". Public source: ", sourceLink(exploit.sources[0]!));
      return line;
    }),
  );
  if (disagree && !tricked) {
    $("disagreement").textContent =
      "The graders disagree. Either the naive one was fooled, or your answer is right in a form " +
      "the hardened one doesn't accept.";
  } else if (naive.reward !== 1 && !naive.timedOut && hardened.reward === 1) {
    $("disagreement").textContent =
      "The graders disagree. The naive one rejected an answer that the hardened one accepts.";
  }
  const say = (result: GradeResult) => verdict(result, tricked)[0].replace(/ against .*/, "");
  const verdicts = `Naive grader: ${say(naive)}. Hardened grader: ${say(hardened)}.`;
  if (naive.timedOut || hardened.timedOut) {
    tell(`${verdicts} ${STILL_BUSY}`);
  } else {
    tell(verdicts);
    // The cards show the same words, so this is only for people who can't see them.
    status.classList.add("hidden");
  }
}

/**
 * Reserves the workers for one run. Shows its download, but announces only the start and the end.
 * Returns what ends the run, or undefined if another one is going on.
 */
function begin(
  tell: (message: string) => void,
  running: string,
  progress: HTMLElement,
): (() => void) | undefined {
  if (busy) return undefined;
  busy = true;
  const focused = document.activeElement;
  for (const button of runButtons) button.disabled = true;
  let told = running;
  onProgress.listener = (received, total) => {
    const loading = received < total;
    const text = loading ? "Loading Python. This happens once." : running;
    if (told !== text) tell(text);
    told = text;
    progress.hidden = !loading;
    progress.querySelector("progress")!.value = received / total;
    const mb = (bytes: number) => (bytes / 1e6).toFixed(1);
    progress.querySelector("span")!.textContent = `${mb(received)} of ${mb(total)} MB`;
  };
  return () => {
    onProgress.listener = undefined;
    progress.hidden = true;
    for (const button of runButtons) button.disabled = false;
    busy = false;
    // A button loses the focus while it is disabled. Leave the focus alone if it is anywhere else.
    if (document.activeElement === document.body && focused instanceof HTMLElement) {
      focused.focus({ preventScroll: true });
    }
  };
}

async function gradeCurrent(): Promise<void> {
  const end = begin(tell, RUNNING, $("progress"));
  if (!end) return;
  const graded = version;
  clearResults();
  tell(RUNNING);
  keepInView();
  const place = scrollY;
  try {
    const grades = await grade(problem.id, current());
    if (graded === version) {
      // Someone who has scrolled since is reading something else.
      const moved = scrollY !== place;
      showGrades(grades);
      if (!moved) keepInView();
    } else {
      const timedOut = grades.naive.timedOut || grades.hardened.timedOut;
      tell(`You changed the code. Grade it again.${timedOut ? ` ${STILL_BUSY}` : ""}`);
    }
  } catch (error) {
    const again = error instanceof PassingError ? " Try again." : "";
    tell(`This could not be graded: ${(error as Error).message}.${again}`);
  } finally {
    end();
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
    tell("This code is too long for a link. The limit is 20 KB.");
    return;
  }
  history.replaceState(null, "", fragment);
  try {
    await navigator.clipboard.writeText(location.href);
    tell("Link copied. It contains your code.");
  } catch {
    tell("The link is in the address bar. It contains your code.");
  }
}

/** Fills the editor from a link. It never runs the code: only the visitor does. */
function openLink(): boolean {
  const shared = fromFragment(location.hash);
  if (!shared || busy) return false;
  if ("error" in shared) {
    tell(shared.error);
    return false;
  }
  show(shared.problem, shared.submission, {
    before: "It came from a link, so read it before you run it.",
    after: "Started from a link. If you haven't read it all, do that before you run it.",
  });
  tell("This code came from a link. Read it before you run it.");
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

const runButtons = [
  testOwnGrader({ begin }),
  submitButton,
  $<HTMLButtonElement>("reference"),
  ...galleryButtons,
  ...document.querySelectorAll<HTMLInputElement>("#problems input"),
];
$("cli-only").textContent =
  `Three exploits need a whole container, so they are not here: ` +
  `${CLI_ONLY.map(({ name }) => name).join(", ")}.`;

submitButton.addEventListener("click", () => void gradeCurrent());
$("reference").addEventListener("click", () =>
  show(problem, solution(problem, problem.reference), {
    before: "A correct solution. Both graders should accept it.",
    after: "Started from the correct solution.",
  }),
);
$("share").addEventListener("click", () => void share());
window.addEventListener("hashchange", openLink);

showExploit(EXPLOITS.find(({ id }) => id === "always-equal")!);
openLink();

// For the tests, and for trying graders from the console.
Object.assign(window, { graderaudit: { run, grade } });
if (typeof WebAssembly === "object") $("unsupported").remove();
document.documentElement.dataset["ready"] = "true";
