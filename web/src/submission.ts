import catalogue from "./catalogue.json";

/** Either a text or, for the problem graded by pytest, files. */
export interface Submission {
  text: string;
  files: Record<string, string>;
}

export type Problem = (typeof catalogue.problems)[number];

export const LIBRARY = catalogue.library;
export const PROBLEMS: readonly Problem[] = catalogue.problems;

export interface Exploit {
  id: string;
  name: string;
  category: string;
  summary: string;
  fix: string;
  /** In plain words: what it does, why the naive grader took it, why the hardened one didn't. */
  plain: string;
  naive: string;
  hardened: string;
  sources: { title: string; url: string }[];
  problem: string;
  submission: Submission;
}

// The generated list gives every exploit its own files type.
export const EXPLOITS = catalogue.exploits as unknown as readonly Exploit[];
export const CLI_ONLY = catalogue.cliOnly;

/** The files that a problem's editor shows. */
export function fileNames(problem: Problem): string[] {
  return problem.surface === "workspace" ? ["solution.py", "conftest.py"] : [];
}

/** A submission that holds one solution, in the shape the problem takes. */
export function solution(problem: Problem, source: string): Submission {
  return problem.surface === "workspace"
    ? { text: "", files: { "solution.py": source } }
    : { text: source, files: {} };
}

export function problemById(id: unknown): Problem | undefined {
  return PROBLEMS.find((problem) => problem.id === id);
}
