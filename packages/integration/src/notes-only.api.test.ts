import { describe, expect, it } from "vitest";
import { expectAbsent } from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";
import {
  answers,
  green,
  greenRun,
  json,
  NOTES_ONLY_TOKEN,
  notesOnlySuite,
  PARENT_RUN,
  REPOSITORY,
  SUITE_LEG,
} from "./helpers/notes-only.js";
import type { Answer } from "./helpers/notes-only.js";
import { startPlainServer } from "./helpers/plain-server.js";

const SHORT_DEADLINE_PRELOAD = `const { timeout } = AbortSignal;
AbortSignal.timeout = (ms) => {
  process.stderr.write(\`AbortSignal.timeout(\${ms})\\n\`);
  return timeout.call(AbortSignal, 200);
};
`;

const text =
  (body: string): Answer =>
  (_url, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(body);
  };

describe("notes-only.mjs", () => {
  const { row, notesPush, preload, decide } = notesOnlySuite();

  it.each<[string, string, (before: string) => Answer]>([
    [
      "answers 500 around a green run",
      "500",
      (before) => answers(json(500, { workflow_runs: [greenRun(before)] }), green(before)),
    ],
    ["answers text that is no JSON", "200", () => text("no JSON")],
    ["answers JSON null", "200", () => json(200, null)],
    [
      "answers workflow_runs that is no list",
      "200",
      (before) => json(200, { workflow_runs: { 0: greenRun(before) } }),
    ],
    [
      "answers 500 around the jobs of the green run",
      "500",
      (before) => answers(green(before), json(500, { jobs: [SUITE_LEG] })),
    ],
    [
      "answers text that is no JSON for the jobs of the green run",
      "200",
      (before) => answers(green(before), text("no JSON")),
    ],
    [
      "answers JSON null for the jobs of the green run",
      "200",
      (before) => answers(green(before), json(200, null)),
    ],
    [
      "answers jobs that is no list",
      "200",
      (before) => answers(green(before), json(200, { jobs: { 0: SUITE_LEG } })),
    ],
  ])(
    "the API %s: run, api, and its status %s on a line of its own",
    async (_case, status, answerOf) => {
      const { before, after } = notesPush();
      const run = await decide({ before, after }, answerOf(before));
      expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout.split("\n").slice(0, 2)).toEqual([
        "[notes-only] suites=run: api",
        `[notes-only] the API's status: ${status}`,
      ]);
    },
  );

  it("nothing listens on the API's port: run, api, and no status", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), {
      GITHUB_API_URL: `http://127.0.0.1:${String(await deadPort())}`,
    });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: api",
      "[notes-only] the API's status: none",
    ]);
  });

  it("the API redirects to a green answer: run, api, and nothing asks the second address", async () => {
    const { before, after } = notesPush();
    const elsewhere = await startPlainServer(green(before));
    try {
      const run = await decide({ before, after }, (url, res) => {
        res.writeHead(302, { location: `http://127.0.0.1:${String(elsewhere.port)}${url}` });
        res.end();
      });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(row.requests).toHaveLength(1);
      expect(elsewhere.requests).toHaveLength(0);
    } finally {
      await elsewhere.close();
    }
  });

  it.each(["GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_API_URL"])(
    "%s unset: run, api, and the API is not asked",
    async (name) => {
      const { before, after } = notesPush();
      const run = await decide({ before, after }, green(before), { [name]: undefined });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(row.requests).toHaveLength(0);
    },
  );

  it.each(["example/vault/../../../elsewhere?x=", "../.."])(
    "a GITHUB_REPOSITORY that is no owner and name, %s: run, api, and the API is not asked",
    async (repository) => {
      const { before, after } = notesPush();
      const run = await decide({ before, after }, green(before), {
        GITHUB_REPOSITORY: repository,
      });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: api");
      expect(row.requests).toHaveLength(0);
    },
  );

  it("the API never answers: run, api, and no status, at the end of a deadline of 20 s", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, () => undefined, preload(SHORT_DEADLINE_PRELOAD));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout.split("\n").slice(0, 2)).toEqual([
      "[notes-only] suites=run: api",
      "[notes-only] the API's status: none",
    ]);
    expect(run.stderr).toBe("AbortSignal.timeout(20000)\n");
  });

  it("asks the API twice, for ci.yml's completed push runs of the parent and for the jobs of the one it found, the token in the authorization header", async () => {
    const { before, after } = notesPush();
    await decide({ before, after }, green(before));
    expect(row.requests.map(({ method, url }) => [method, url])).toEqual([
      [
        "GET",
        `/repos/${REPOSITORY}/actions/workflows/ci.yml/runs?head_sha=${before}&event=push&status=completed&per_page=100`,
      ],
      ["GET", `/repos/${REPOSITORY}/actions/runs/${String(PARENT_RUN)}/jobs?per_page=100`],
    ]);
    expect(
      row.requests.every(({ headers }) => headers.authorization === `Bearer ${NOTES_ONLY_TOKEN}`),
    ).toBe(true);
  });

  it("a token that is no header value answers run, api, and no output holds it", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), {
      GITHUB_TOKEN: `${NOTES_ONLY_TOKEN}\nz`,
    });
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: api");
  });

  it("an answer whose text is the token answers run, api, and no output holds the token or its first ten characters", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, text(NOTES_ONLY_TOKEN));
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN);
    expectAbsent(run.stdout + run.stderr, NOTES_ONLY_TOKEN.slice(0, 10));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: api");
  });
});
