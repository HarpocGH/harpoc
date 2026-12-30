import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { green, notesOnlySuite } from "./helpers/notes-only.js";
import type { Pushed } from "./helpers/notes-only.js";

describe("notes-only.mjs", () => {
  const { row, notesPush, decide } = notesOnlySuite();

  it.each<[string, (pushed: Pushed) => { before: string; after: string }]>([
    ["before is forty zeros", ({ after }) => ({ before: "0".repeat(40), after })],
    [
      "before has thirty-nine hex digits",
      ({ before, after }) => ({ before: before.slice(1), after }),
    ],
    ["before has forty-one hex digits", ({ before, after }) => ({ before: `${before}0`, after })],
    [
      "before holds a letter that is no hex digit",
      ({ before, after }) => ({ before: `g${before.slice(1)}`, after }),
    ],
    ["before ends in a line break", ({ before, after }) => ({ before: `${before}\n`, after })],
    [
      "before is in upper-case hex digits",
      ({ before, after }) => ({ before: before.toUpperCase(), after }),
    ],
    ["after is HEAD, a name and no commit id", ({ before }) => ({ before, after: "HEAD" })],
  ])("%s: run, no-before", async (_case, eventOf) => {
    const pushed = notesPush();
    const run = await decide(eventOf(pushed), green(pushed.before));
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: no-before");
  });

  it.each<[string, (pushed: Pushed) => string | undefined]>([
    ["is missing", () => undefined],
    ["holds JSON null", () => "null"],
    [
      "holds before as a list of the parent's id",
      ({ before, after }) => JSON.stringify({ before: [before], after }),
    ],
  ])("an event file that %s: run, no-before", async (_case, contentOf) => {
    const pushed = notesPush();
    const eventPath = join(row.dir, "another-event.json");
    const content = contentOf(pushed);
    if (content !== undefined) writeFileSync(eventPath, content);
    const run = await decide(pushed, green(pushed.before), { GITHUB_EVENT_PATH: eventPath });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: no-before");
  });

  it.each(["pull_request", "workflow_dispatch"])(
    "the event %s answers run, event",
    async (name) => {
      const { before, after } = notesPush();
      const run = await decide({ name, before, after }, green(before));
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: event");
    },
  );

  it.each<[string, string | undefined]>([
    ["2", "2"],
    ["unset", undefined],
  ])(
    "GITHUB_RUN_ATTEMPT %s answers run, attempt: the first attempt alone is let through",
    async (_case, attempt) => {
      const { before, after } = notesPush();
      const run = await decide({ before, after }, green(before), { GITHUB_RUN_ATTEMPT: attempt });
      expect(run.output).toBe("suites=run\n");
      expect(run.stdout).toContain("[notes-only] suites=run: attempt");
    },
  );

  it("GITHUB_EVENT_NAME unset answers run, event: a push alone is let through", async () => {
    const { before, after } = notesPush();
    const run = await decide({ before, after }, green(before), { GITHUB_EVENT_NAME: undefined });
    expect(run.output).toBe("suites=run\n");
    expect(run.stdout).toContain("[notes-only] suites=run: event");
  });
});
