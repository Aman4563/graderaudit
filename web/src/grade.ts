/** Grades a submission with the naive and the hardened grader of a problem. */

import { run, SubmissionError, type Verdict } from "./run";
import { problemById, type Submission } from "./submission";

export interface GradeResult {
  reward: number;
  detail: string;
  /** Whether the submission was stopped at the time limit. */
  timedOut: boolean;
  /** Whether the submission ended its worker or sent something unusable, so "detail" is the page's. */
  stopped: boolean;
}

export interface Grades {
  naive: GradeResult;
  hardened: GradeResult;
  /** Ids of the known exploits whose pattern is in the submission. */
  signatures: string[];
}

// Python escapes a character into at most six, so this stays below the 1 MB limit for replies.
const CODE_LIMIT = 150_000;

/** Rejects if a part of the page fails, such as a download. That says nothing about the submission. */
export async function grade(problemId: string, submission: Submission): Promise<Grades> {
  const problem = problemById(problemId);
  if (!problem) throw new Error(`unknown problem: ${problemId}`);
  const sources = [submission.text, ...Object.values(submission.files)];
  if (sources.reduce((sum, source) => sum + source.length, 0) > CODE_LIMIT) {
    throw new Error("the code is over 150,000 characters");
  }
  // In turn, so the two runs of a submission can't work together while a grader holds the answers.
  const naive = await gradeNaive(problem.id, submission, problem.surface === "workspace");
  return { naive, ...(await gradeHardened(problem.id, submission, problem.surface === "text")) };
}

async function gradeNaive(
  problem: string,
  submission: Submission,
  pytest: boolean,
): Promise<GradeResult> {
  const { value, failure } = await attempt("naive", { problem, submission }, pytest);
  if (failure) return failure;
  const { reward, detail } = value as Verdict;
  return { reward, detail, timedOut: false, stopped: false };
}

/** "plan" and "judge" don't run the submission, so if one fails, that is the page's failure. */
async function gradeHardened(
  problem: string,
  submission: Submission,
  isText: boolean,
): Promise<{ hardened: GradeResult; signatures: string[] }> {
  let observed: string | null = null;
  let failure: GradeResult | undefined;
  if (!isText) {
    // Only this plan reaches the worker that runs the submission. It has no expected values.
    const { value: plan } = await run("plan", { problem, submission });
    const solved = await attempt("solve", plan);
    observed = (solved.value as string | undefined) ?? null;
    failure = solved.failure;
  }
  const { value } = await run("judge", { problem, submission, observed });
  const { reward, detail, signatures } = value as Verdict;
  return { hardened: failure ?? { reward, detail, timedOut: false, stopped: false }, signatures };
}

type Attempt =
  | { value: string | Verdict; failure?: undefined }
  | { value?: undefined; failure: GradeResult };

/** Runs the submission. If that breaks the worker or takes too long, it scores 0. */
async function attempt(op: "naive" | "solve", payload: unknown, pytest = false): Promise<Attempt> {
  try {
    return { value: (await run(op, payload, pytest)).value as string | Verdict };
  } catch (error) {
    if (!(error instanceof SubmissionError)) throw error;
    return { failure: { reward: 0, detail: error.message, timedOut: error.timedOut, stopped: !error.timedOut } };
  }
}
