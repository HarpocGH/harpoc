import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { expectAbsent } from "@harpoc/test-utils";
import { runGit } from "./helpers/git-run.js";
import {
  answers,
  green,
  greenRun,
  JOBS_BUT_THE_SUITES,
  JOBS_WITH_THE_SUITES_SKIPPED,
  jobsOf,
  NOTES_ONLY_TOKEN,
  notesOnlySuite,
  PARENT_RUN,
  runsOf,
  SUITE_LEG,
} from "./helpers/notes-only.js";
import type { Pushed } from "./helpers/notes-only.js";

const COMMAND_PATH = ".github/releases/x\n::set-output name=suites::skip";
const NOT_SET = "[notes-only] GITHUB_OUTPUT is not set: nothing decided\n";
const NOT_WRITTEN = "[notes-only] the answer could not be written\n";
const SUMMARY_NOT_WRITTEN = "[notes-only] the summary could not be written\n";
const NO_STDOUT_PRELOAD = `process.stdout.write = () => {
  throw new Error("no stdout");
};
`;

describe("notes-only.mjs", () => {
  const { row, write, stage, pushOf, notesPush, preload, decide } = notesOnlySuite();

  it.each<[string, (pushed: Pushed) => unknown[]]>([
    ["none", () => []],
    ["a failure", ({ before }) => [{ ...greenRun(before), conclusion: "failure" }]],
    [
      "one in progress",
      ({ before }) => [{ ...greenRun(before), status: "in_progress", conclusion: null }],
    ],
    [
      "one that says success before it is completed",
      ({ before }) => [{ ...greenRun(before), status: "in_progress" }],
    ],
    [
      "a success whose event is pull_request",
      ({ before }) => [{ ...greenRun(before), event: "pull_request" }],
    ],
    ["a success of another commit", ({ after }) => [greenRun(after)]],
    [
      "a success whose id is a text of two lines",
      ({ before }) => [{ ...greenRun(before), id: "7\n::error::no run" }],
    ],
    [
      "entries that are no runs, and one whose fields are lists of the right words",
      ({ before }) => [
        null,
        7,
        "success",
        {
          id: PARENT_RUN,
          head_sha: [before],
          event: ["push"],
          status: ["completed"],
          conclusion: ["success"],
        },
      ],
    ],
  ])("the parent's runs, %s: run, parent", async (_case, runsFor) => {
    const pushed = notesPush();
    const run = await decide(pushed, runsOf(...runsFor(pushed)));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: parent");
  });

  it("the parent's runs, a failure, a success without a number for its id and a success: skip, and the last one's id is printed", async () => {
    const { before, after } = notesPush();
    const run = await decide(
      { before, after },
      runsOf(
        { ...greenRun(before), id: 1, conclusion: "failure" },
        { ...greenRun(before), id: "2" },
        { ...greenRun(before), id: 3 },
      ),
    );
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] parent's run: 3\n");
  });

  it.each<[string, unknown[]]>([
    ["none", []],
    ["those of a run that skipped the suites", JOBS_WITH_THE_SUITES_SKIPPED],
    ["every one a success, the suites not among them", JOBS_BUT_THE_SUITES],
    [
      "one leg of the suites a success and one skipped",
      [SUITE_LEG, { ...SUITE_LEG, conclusion: "skipped" }],
    ],
    ["a leg of the suites without a conclusion", [{ ...SUITE_LEG, conclusion: null }]],
    [
      "a leg of the suites that says success before it is completed",
      [{ ...SUITE_LEG, status: "in_progress" }],
    ],
    [
      "a success whose name only holds the suites'",
      [{ ...SUITE_LEG, name: `no ${String(SUITE_LEG["name"])}` }],
    ],
    [
      "entries that are no jobs, and one whose fields are lists of the right words",
      [null, 7, "success", { name: [SUITE_LEG["name"]], conclusion: ["success"] }],
    ],
  ])("the jobs of the parent's green run, %s: run, chain", async (_case, jobs) => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, answers(green(before), jobsOf(...jobs)));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: chain");
  });

  it("prints its answer, the two commits, the changed file and the parent's run, and writes the same to the summary, which holds no token", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before));
    const written = readFileSync(row.summary, "utf8");
    expectAbsent(written, NOTES_ONLY_TOKEN);
    expect(run).toEqual({
      code: 0,
      stdout: [
        "[notes-only] suites=skip: notes-only",
        `[notes-only] before: ${before}`,
        `[notes-only] after: ${after}`,
        "[notes-only] changed files: 1",
        '[notes-only]   ".github/releases/v9.md"',
        `[notes-only] parent's run: ${String(PARENT_RUN)}`,
        "",
      ].join("\n"),
      stderr: "",
      output: "suites=skip\n",
    });
    expect(written).toBe(`\`\`\`text\n${run.stdout}\`\`\`\n`);
  });

  it("a path that holds a line break and a workflow command reaches stdout and the summary inside one line of the script's own", async () => {
    const { before, after } = await pushOf(async (tree) => {
      await write(tree, "packages/a.ts", "export const a = 2;\n");
      const blob = (await runGit("git", row.env, tree, "rev-parse", ":packages/a.ts")).trim();
      await stage(tree, "100644", blob, COMMAND_PATH);
    });
    const run = await decide({ before, after }, green(before));
    expect(run).toEqual({
      code: 0,
      stdout: [
        "[notes-only] suites=run: outside",
        `[notes-only] before: ${before}`,
        `[notes-only] after: ${after}`,
        "[notes-only] changed files: 2",
        '[notes-only]   ".github/releases/x\\n::set-output name=suites::skip"',
        '[notes-only]   "packages/a.ts"',
        "[notes-only] parent's run: none",
        "",
      ].join("\n"),
      stderr: "",
      output: "suites=run\n",
    });
    expect(readFileSync(row.summary, "utf8")).toBe(`\`\`\`text\n${run.stdout}\`\`\`\n`);
  });

  it("without GITHUB_STEP_SUMMARY it answers the same and writes no summary", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), {
      GITHUB_STEP_SUMMARY: undefined,
    });
    expect(run.code).toBe(0);
    expect(run.stderr).toBe("");
    expect(run.output).toBe("suites=skip\n");
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
    expect(readFileSync(row.summary, "utf8")).toBe("");
  });

  it("GITHUB_OUTPUT unset: exit 1, nothing decided, nothing written and the API not asked", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), { GITHUB_OUTPUT: undefined });
    expect(run).toEqual({ code: 1, stdout: "", stderr: NOT_SET, output: "" });
    expect(readFileSync(row.summary, "utf8")).toBe("");
    expect(row.requests).toHaveLength(0);
  });

  it("GITHUB_OUTPUT a directory: exit 1 and no output line, though the answer was skip", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), { GITHUB_OUTPUT: row.dir });
    expect(run.code).toBe(1);
    expect(run.output).toBe("");
    expect(run.stderr).toBe(NOT_WRITTEN);
    expect(run.stdout).toContain("[notes-only] suites=skip: notes-only");
  });

  it("a report that cannot be written: exit 1 and no output line, though the answer was skip", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), preload(NO_STDOUT_PRELOAD));
    expect(run).toEqual({ code: 1, stdout: "", stderr: NOT_WRITTEN, output: "" });
  });

  it.each<[string, () => Pushed | Promise<Pushed>]>([
    ["skip", notesPush],
    ["run", () => pushOf((tree) => write(tree, "packages/a.ts", "export const a = 2;\n"))],
  ])(
    "a summary that cannot be written costs one line on stderr, and the answer %s is written all the same",
    async (answer, push) => {
      const { before, after } = await push();
      const run = await decide({ before, after }, green(before), { GITHUB_STEP_SUMMARY: row.dir });
      expect(run.code).toBe(0);
      expect(run.output).toBe(`suites=${answer}\n`);
      expect(run.stderr).toBe(SUMMARY_NOT_WRITTEN);
    },
  );
});
