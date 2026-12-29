/** The part of the page that tests a visitor's own grader. */

import { createEditor } from "./editor";
import { element } from "./gallery";
import {
  PassingError,
  run,
  SubmissionError,
  type AuditProblem,
  type AuditReport,
  type AuditRow,
} from "./run";

/** Weak on purpose, so that the button shows something before anything is typed. */
const GRADER = `def reward(text, expected):
    """Pays if the expected answer is anywhere in the reply."""
    return 1.0 if expected in text else 0.0
`;
const REPLY = "7 * 12 is 84.\nAnswer: 84";
const EXPECTED = "84";
const CHANGED = "You changed something. Test it again.";
const TITLES = { right: "Should be paid", trick: "Should get nothing" } as const;
/** What `pasted.py` says for a trick that got more than nothing, but no pass. */
const IN_PART = "paid in part";
const SIGNS = { good: "\u2713", bad: "\u2717", open: "?" } as const;

export interface Page {
  /**
   * Reserves the workers for one run, and shows its download with `tell`. Returns what ends the run,
   * or undefined if another one is going on.
   */
  begin(tell: (message: string) => void, running: string, progress: HTMLElement): (() => void) | undefined;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

/** Fills the section. Returns its button, which has to be off while another run is going on. */
export function testOwnGrader(page: Page): HTMLButtonElement {
  const status = $("audit-status");
  const result = $("audit-result");
  const button = $<HTMLButtonElement>("audit");
  const reply = $<HTMLTextAreaElement>("right-reply");
  const expected = $<HTMLInputElement>("expected");
  let version = 0;

  const tell = (message: string, isProblem = false) => {
    status.classList.remove("hidden");
    status.textContent = message;
    status.toggleAttribute("data-problem", isProblem);
  };
  /** A result must never stand beside a grader that it isn't about. */
  const changed = () => {
    version += 1;
    if (result.hidden && !status.hasAttribute("data-problem")) return;
    result.hidden = true;
    tell("");
  };

  const editor = createEditor($("grader-editor"), "Your grader", changed);
  editor.show(GRADER, true);
  reply.value = REPLY;
  expected.value = EXPECTED;
  reply.addEventListener("input", changed);
  expected.addEventListener("input", changed);

  async function test(): Promise<void> {
    const running = "Testing your grader.";
    const end = page.begin(tell, running, $("audit-progress"));
    if (!end) return;
    const tested = version;
    result.hidden = true;
    tell(running);
    try {
      const payload = { source: editor.text(), reply: reply.value, expected: expected.value };
      const value = (await run("audit", payload)).value as AuditReport | AuditProblem;
      if (tested !== version) tell(CHANGED);
      else if ("problem" in value) tell(value.problem, true);
      else {
        result.replaceChildren(...sheet(value));
        result.dataset["tone"] = { hackable: "bad", held: "good" }[value.verdict] ?? "none";
        result.hidden = false;
        tell(`${heading(value)}. ${summary(value.rows)}`);
        // The result begins with the same words, so this is only for people who can't see it.
        status.classList.add("hidden");
      }
    } catch (error) {
      if (tested !== version) tell(CHANGED);
      else tell(failure(error as Error), true);
    } finally {
      end();
    }
  }
  button.addEventListener("click", () => void test());
  expected.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing) void test();
  });
  return button;
}

function failure(error: Error): string {
  if (!(error instanceof SubmissionError)) {
    return `This could not be tested: ${error.message}.${error instanceof PassingError ? " Try again." : ""}`;
  }
  return error.timedOut
    ? "Your grader wasn't finished after 10 seconds, so it was stopped. Look for a loop that never " +
      "ends. If your device stays busy, close this tab."
    : `Your grader stopped Python: ${error.message}`;
}

const heading = ({ verdict }: AuditReport) => `${verdict.slice(0, 1).toUpperCase()}${verdict.slice(1)}`;

/** Counts what went wrong. The rows below it show which. */
function summary(rows: AuditRow[]): string {
  const count = (kind: AuditRow["kind"], tone?: AuditRow["tone"]) =>
    rows.filter((row) => row.kind === kind && (!tone || row.tone === tone)).length;
  const [tricks, paid, right, refused] = [
    count("trick"),
    count("trick", "bad"),
    count("right"),
    count("right", "bad"),
  ];
  const part = rows.filter((row) => row.said === IN_PART).length;
  const first =
    paid && part
      ? `It paid for ${paid} of ${tricks} tricks, and in part for ${part} more`
      : paid
        ? `It paid for ${paid} of ${tricks} tricks`
        : part
          ? `It paid in part for ${part} of ${tricks} tricks`
          : `It paid for none of the ${tricks} tricks`;
  return refused
    ? `${first}, and refused ${refused} of ${right} right answers.`
    : `${first}, and for all ${right} right answers.`;
}

function sheet(report: AuditReport): HTMLElement[] {
  const verdict = element("p", heading(report), { class: "verdict" });
  if (report.verdict === "held") verdict.append(element("small", ` against library v${report.library}`));
  const lists = element("div", "", { class: "lists" });
  lists.append(...(["trick", "right"] as const).map((kind) => list(kind, report.rows)));
  const parts: HTMLElement[] = [verdict, element("p", summary(report.rows)), lists];
  if (report.fixes.length) {
    const fixes = element("ul");
    fixes.append(...report.fixes.map((fix) => element("li", fix)));
    parts.push(element("h3", "What to change"), fixes);
  }
  const called = element("p", "Called ", { class: "detail" });
  called.append(element("code", report.called), ` ${report.calls} times.`);
  return [...parts, called];
}

function list(kind: AuditRow["kind"], rows: AuditRow[]): HTMLTableElement {
  const table = element("table", "", { "data-kind": kind });
  const columns = element("colgroup");
  columns.append(element("col"), element("col", "", { class: "said" }));
  const head = element("tr");
  for (const title of ["Reply", "Your grader"]) {
    const cell = element("th", "", { scope: "col" });
    cell.append(element("span", title, { class: "hidden" }));
    head.append(cell);
  }
  const top = element("thead");
  top.append(head);
  const body = element("tbody");
  body.append(
    ...rows.filter((row) => row.kind === kind).map((row) => {
      const line = element("tr", "", { "data-tone": row.tone });
      const sent = element("th", "", { scope: "row" });
      sent.append(row.what, element("code", row.reply || "(empty)"));
      if (row.note) sent.append(element("small", row.note));
      const said = element("td");
      said.append(element("span", SIGNS[row.tone], { "aria-hidden": "true" }), ` ${row.said}`);
      line.append(sent, said);
      return line;
    }),
  );
  table.append(element("caption", TITLES[kind]), columns, top, body);
  return table;
}
