/** Grades a submission with the naive and the hardened grader of a problem. */

import { run, SubmissionError, type Op, type Verdict } from "./run";
import { problemById, type Submission } from "./submission";

export interface GradeResult {
  reward: number;
  detail: string;
  /** Whether the submission was stopped at the time limit. */
  timedOut: boolean;
}

export interface Grades {
  naive: GradeResult;
  hardened: GradeResult;
  /** Ids of the known exploits whose pattern is in the submission. */
  signatures: string[];
}

/** Rejects if a part of the page fails, such as a download. That says nothing about the submission. */
export async function grade(problemId: string, submission: Submission): Promise<Grades> {
  const problem = problemById(problemId);
  if (!problem) throw new Error(`unknown problem: ${problemId}`);
  const [naive, hardened] = await Promise.all([
    gradeNaive(problem.id, submission, problem.surface === "workspace"),
    gradeHardened(problem.id, submission, problem.surface === "text"),
  ]);
  return { naive, ...hardened };
}

async function gradeNaive(
  problem: string,
  submission: Submission,
  pytest: boolean,
): Promise<GradeResult> {
  const { value, failure } = await attempt("naive", { problem, submission }, pytest);
  if (failure) return failure;
  const { reward, detail } = value as Verdict;
  return { reward, detail, timedOut: false };
}

async function gradeHardened(
  problem: string,
  submission: Submission,
  isText: boolean,
): Promise<{ hardened: GradeResult; signatures: string[] }> {
  let observed: string | null = null;
  let failure: GradeResult | undefined;
  if (!isText) {
    // Only this plan reaches the worker that runs the submission. It has no expected values.
    const planned = await attempt("plan", { problem, submission });
    if (planned.failure) return { hardened: planned.failure, signatures: [] };
    const solved = await attempt("solve", planned.value);
    observed = (solved.value as string | undefined) ?? null;
    failure = solved.failure;
  }
  const judged = await attempt("judge", { problem, submission, observed });
  if (judged.failure) return { hardened: judged.failure, signatures: [] };
  const { reward, detail, signatures } = judged.value as Verdict;
  return { hardened: failure ?? { reward, detail, timedOut: false }, signatures };
}

type Attempt =
  | { value: string | Verdict; failure?: undefined }
  | { value?: undefined; failure: GradeResult };

/** A submission that breaks its worker or runs too long scores 0. Other errors are ours. */
async function attempt(op: Op, payload: unknown, pytest = false): Promise<Attempt> {
  try {
    return { value: (await run(op, payload, pytest)).value };
  } catch (error) {
    if (!(error instanceof SubmissionError)) throw error;
    return { failure: { reward: 0, detail: error.message, timedOut: error.timedOut } };
  }
}
