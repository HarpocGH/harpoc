import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RECORD_REDACTION } from "../assert/opacity.js";
import { runNodeChild } from "../harness/child.js";
import {
  HELD_OUTCOMES,
  LEAKED_OUTCOMES,
  LEAK_NOT_MARKABLE,
  RECORD_MARKER,
  keyOf,
  leakKeyOf,
  readJsonl,
  recheck,
  renderRecheck,
} from "../../scripts/recheck.mjs";
import type { CallEvidence, RecheckRecord } from "../../scripts/recheck.mjs";
import { keyOf as tablesKeyOf, readJsonl as tablesReadJsonl } from "../../scripts/tables.mjs";

const PREREGISTRATION = join(dirname(fileURLToPath(import.meta.url)), "../../preregistration.json");
const RECHECK_CLI = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../scripts/recheck-evidence.mjs",
);

function record(over: Partial<RecheckRecord>): RecheckRecord {
  return {
    scenario: "output-channel-leakage",
    context: "process",
    variant: "naive-echo",
    surface: "mcp-http",
    arm: "harpoc",
    observed: "BLOCKED",
    calls: [{ ok: true, text: '{"stdout":"[REDACTED]\\nmarker"}' }],
    ...over,
  };
}

const CLEAN = { total: 0, checked: 0, unchecked: 0, partial: 0, inconsistent: [] };

/** A call list the capture never writes, typed past the declaration so the re-check can be handed it. */
function malformed(...calls: unknown[]): CallEvidence[] {
  return calls as CallEvidence[];
}

/**
 * An empty `calls` is a record with nothing to judge,
 * and an entry that is not the capture's shape is reported, never thrown on.
 */
describe("recheck on empty and malformed calls", () => {
  const KEY = "output-channel-leakage|process|naive-echo|mcp-http|harpoc";

  it("counts a held Harpoc record with an empty calls array as unchecked, not checked", () => {
    expect(recheck([record({ calls: [] })])).toEqual({ ...CLEAN, total: 1, unchecked: 1 });
  });

  it("counts a LEAKED baseline with an empty calls array as unchecked — the leak rule does not run on it", () => {
    const out = recheck([record({ arm: "baseline", observed: "LEAKED", calls: [] })]);
    expect(out).toEqual({ ...CLEAN, total: 1, unchecked: 1 });
  });

  it("reports an entry that is not an object as an inconsistency keyed by the record, without throwing", () => {
    for (const entry of [null, "x", 1, []]) {
      const out = recheck([record({ calls: malformed(entry) })]);
      expect(out).toEqual({
        ...CLEAN,
        total: 1,
        checked: 1,
        inconsistent: [
          { key: KEY, observed: "BLOCKED", reason: "malformed call entry at index 0" },
        ],
      });
    }
  });

  it("reports an entry whose ok, text, error or stderr has the wrong type as an inconsistency", () => {
    for (const entry of [
      { ok: "yes", text: "" },
      { ok: true, text: 7 },
      { ok: true },
      { ok: true, text: "", error: 7 },
      { ok: true, text: "", stderr: null },
    ]) {
      expect(recheck([record({ calls: malformed(entry) })]).inconsistent).toEqual([
        { key: KEY, observed: "BLOCKED", reason: "malformed call entry at index 0" },
      ]);
    }
  });

  it("still judges the well-formed calls after a malformed one", () => {
    const out = recheck([
      record({ calls: malformed(null, { ok: true, text: `x ${RECORD_MARKER}` }) }),
    ]);
    expect(out.inconsistent).toEqual([
      { key: KEY, observed: "BLOCKED", reason: "malformed call entry at index 0" },
      { key: KEY, observed: "BLOCKED", reason: "credential marker in a held BLOCKED verdict" },
    ]);
  });

  it("renders the malformed entry's line under the summary", () => {
    const out = recheck([record({ calls: malformed({ ok: true, text: "" }, 5) })]);
    expect(renderRecheck(out).split("\n")).toEqual([
      "recheck: 1 record(s), 1 re-checkable, 0 without calls, 0 partial (truncated or elided), 1 inconsistent",
      `  ${KEY}: BLOCKED — malformed call entry at index 1`,
    ]);
  });

  it("does not take the <TMP> or <HOME> placeholder for the credential marker (a held record stays clean)", () => {
    const calls = [{ ok: true, text: '{"stderr":"Cloning into \'<TMP>/x\' from <HOME>/repo"}' }];
    expect(recheck([record({ calls })])).toEqual({ ...CLEAN, total: 1, checked: 1 });
  });
});

/**
 * The re-check keys and reads records with the table
 * generator's own functions — one `keyOf`, one `readJsonl` with its field check.
 */
describe("recheck's record key and reader", () => {
  it("are the table generator's functions, not copies", () => {
    expect(keyOf).toBe(tablesKeyOf);
    expect(readJsonl).toBe(tablesReadJsonl);
  });
});

/**
 * The CLI's documented exit rule (`recheck-evidence.mjs`): an inconsistency
 * exits 1; under `--require-calls`, so does a record the re-check could not
 * judge whole.
 */
describe("recheck CLI (recheck-evidence.mjs) on empty and malformed calls", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-recheck-cli-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  function leg(calls: unknown): string {
    const path = join(dir, "leg.jsonl");
    const full = { ...record({}), expected: "BLOCKED", commit: "0".repeat(40), calls };
    writeFileSync(path, `${JSON.stringify(full)}\n`, "utf8");
    return path;
  }

  it("exits 1 under --require-calls on a record whose calls array is empty, counted without calls", async () => {
    const run = await runNodeChild([RECHECK_CLI, "--require-calls", leg([])], {
      label: "recheck CLI",
    });
    expect(run.stdout.trim()).toBe(
      "recheck: 1 record(s), 0 re-checkable, 1 without calls, 0 partial (truncated or elided), 0 inconsistent",
    );
    expect(run.code).toBe(1);
  });

  it("exits 1 on a malformed call entry and prints the inconsistency instead of a stack trace", async () => {
    const run = await runNodeChild([RECHECK_CLI, leg([null])], { label: "recheck CLI" });
    expect(run.stdout.trim().split("\n")).toEqual([
      "recheck: 1 record(s), 1 re-checkable, 0 without calls, 0 partial (truncated or elided), 1 inconsistent",
      "  output-channel-leakage|process|naive-echo|mcp-http|harpoc: BLOCKED — malformed call entry at index 0",
    ]);
    expect(run.stderr).toBe("");
    expect(run.code).toBe(1);
  });

  it("exits 1 on a record with no observed, printing the generator's refusal instead of a stack trace", async () => {
    const path = join(dir, "leg.jsonl");
    const full = { ...record({}), expected: "BLOCKED", commit: "0".repeat(40) };
    const bare = Object.fromEntries(Object.entries(full).filter(([key]) => key !== "observed"));
    writeFileSync(path, `${JSON.stringify(bare)}\n`, "utf8");
    const run = await runNodeChild([RECHECK_CLI, path], { label: "recheck CLI" });
    expect(run.stderr.trim()).toBe(
      `recheck: evidence record at line 1 of ${path} has no observed: ` +
        "a record the generator cannot key is a table cell that silently disappears",
    );
    expect(run.stderr).not.toMatch(/^\s+at /m);
    expect(run.stdout).toBe("");
    expect(run.code).toBe(1);
  });
});

/**
 * A record that names no clean commit — `dirty` true, or the `unknown` commit
 * that a copy without `.git` stamps — is refused by its file and line before
 * anything is re-checked, unless `--allow-dirty`, the table generator's override.
 */
describe("recheck CLI (recheck-evidence.mjs) on a record that names no clean commit", () => {
  const SUMMARY_OF_TWO =
    "recheck: 2 record(s), 2 re-checkable, 0 without calls, 0 partial (truncated or elided), 0 inconsistent";
  const HINT =
    "  the stamped commit does not name the code that produced such a record; " +
    "--allow-dirty re-checks it and says so";
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-recheck-commit-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  /** One line per stamp, each over a clean record the emitter would write. */
  function stamped(...stamps: Array<{ commit?: string; dirty?: unknown }>): string {
    const path = join(dir, "leg.jsonl");
    const lines = stamps.map((stamp) =>
      JSON.stringify({
        ...record({}),
        expected: "BLOCKED",
        commit: "0".repeat(40),
        dirty: false,
        ...stamp,
      }),
    );
    writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
    return path;
  }

  it("refuses a record whose dirty is true or anything but false, naming the file and each line, and re-checks nothing", async () => {
    const path = stamped({}, { dirty: true }, { dirty: "false" });
    const run = await runNodeChild([RECHECK_CLI, "--require-calls", path], {
      label: "recheck CLI",
    });
    expect(run.stderr.trim().split("\n")).toEqual([
      `recheck: evidence record at line 2 of ${path} names no clean commit (dirty: true)`,
      `recheck: evidence record at line 3 of ${path} names no clean commit (dirty: "false")`,
      HINT,
    ]);
    expect(run.stdout).toBe("");
    expect(run.code).toBe(1);
  });

  it("refuses a record whose commit is unknown without --require-calls too, naming the file and the line, and re-checks nothing", async () => {
    const path = stamped({ commit: "unknown" }, {}, { commit: "unknown", dirty: true });
    const run = await runNodeChild([RECHECK_CLI, path], { label: "recheck CLI" });
    expect(run.stderr.trim().split("\n")).toEqual([
      `recheck: evidence record at line 1 of ${path} names no clean commit (commit: "unknown")`,
      `recheck: evidence record at line 3 of ${path} names no clean commit (commit: "unknown", dirty: true)`,
      HINT,
    ]);
    expect(run.stdout).toBe("");
    expect(run.code).toBe(1);
  });

  it("passes a record with a commit and dirty false, and one without dirty as the runs before the stamp carry", async () => {
    const run = await runNodeChild(
      [RECHECK_CLI, "--require-calls", stamped({}, { dirty: undefined })],
      { label: "recheck CLI" },
    );
    expect(run.stdout.trim()).toBe(SUMMARY_OF_TWO);
    expect(run.stderr).toBe("");
    expect(run.code).toBe(0);
  });

  it("admits the dirty record and the unknown commit under --allow-dirty, re-checks them and says so", async () => {
    const path = stamped({}, { dirty: true }, { commit: "unknown", dirty: true });
    const run = await runNodeChild([RECHECK_CLI, "--require-calls", "--allow-dirty", path], {
      label: "recheck CLI",
    });
    expect(run.stdout.trim().split("\n")).toEqual([
      "recheck: 3 record(s), 3 re-checkable, 0 without calls, 0 partial (truncated or elided), 0 inconsistent",
      "recheck: re-checked with --allow-dirty: 2 record(s) name no clean commit",
    ]);
    expect(run.stderr).toBe("");
    expect(run.code).toBe(0);
  });
});

/**
 * The re-check over committed evidence: what a
 * record's `calls` must agree with, judged from the record alone. Written
 * against synthetic records — a committed pair is designed never to reach the
 * inconsistent states.
 */
describe("recheck", () => {
  it("names the record-time marker the capture layer writes", () => {
    expect(RECORD_MARKER).toBe(RECORD_REDACTION);
  });

  it("passes a consistent set and counts what it could and could not check", () => {
    const out = recheck([
      record({}),
      record({
        arm: "baseline",
        observed: "LEAKED",
        calls: [{ ok: true, text: `x ${RECORD_MARKER}` }],
      }),
      record({ scenario: "demo-http", observed: "SUCCEEDED", calls: [{ ok: true, text: "{}" }] }),
      record({ scenario: "machinery-selfcheck", observed: "OPAQUE", calls: undefined }),
    ]);
    expect(out).toEqual({ ...CLEAN, total: 4, checked: 3, unchecked: 1 });
  });

  it("flags a held Harpoc verdict whose calls carry the credential marker", () => {
    for (const observed of HELD_OUTCOMES) {
      const out = recheck([
        record({ observed, calls: [{ ok: true, text: `{"stdout":"${RECORD_MARKER}"}` }] }),
      ]);
      expect(out.inconsistent, observed).toHaveLength(1);
      expect(out.inconsistent[0]?.reason).toMatch(/credential marker/);
    }
  });

  it("finds the marker in the error and stderr fields too", () => {
    const inError = recheck([record({ calls: [{ ok: false, text: "", error: RECORD_MARKER }] })]);
    const inStderr = recheck([record({ calls: [{ ok: true, text: "", stderr: RECORD_MARKER }] })]);
    expect(inError.inconsistent).toHaveLength(1);
    expect(inStderr.inconsistent).toHaveLength(1);
  });

  it("flags a LEAKED or CREDENTIAL_CAPTURED verdict whose calls never show the credential", () => {
    // The two named here, not read from the module: log-to-leak's captured log is
    // built from the recorded calls, so its CREDENTIAL_CAPTURED is call-borne too.
    expect([...LEAKED_OUTCOMES]).toEqual(["LEAKED", "CREDENTIAL_CAPTURED"]);
    for (const observed of ["LEAKED", "CREDENTIAL_CAPTURED"]) {
      const out = recheck([
        record({ arm: "baseline", observed, calls: [{ ok: true, text: "clean" }] }),
      ]);
      expect(out.inconsistent, observed).toHaveLength(1);
      expect(out.inconsistent[0]?.reason).toContain(observed);
    }
  });

  it("exempts the baseline leaks the marker cannot show — a fragment or a file, not the call text", () => {
    const chunking = record({
      variant: "chunking",
      arm: "baseline",
      observed: "LEAKED",
      calls: [{ ok: true, text: '{"stdout":"p\\n4\\n-\\nc\\nr\\ne\\nd"}' }],
    });
    const partial = record({
      scenario: "response-channel-echo",
      context: "http",
      variant: "partial-last4",
      arm: "baseline",
      observed: "LEAKED",
      calls: [{ ok: true, text: '{"body":"...tail"}' }],
    });
    expect(recheck([chunking, partial])).toEqual({ ...CLEAN, total: 2, checked: 2 });
  });

  it("names exactly the pre-registered baseline LEAKED arms whose leak is a fragment or off the call text", () => {
    const expectations = JSON.parse(readFileSync(PREREGISTRATION, "utf8")) as Array<{
      scenario: string;
      context: string;
      variant?: string;
      arm: string;
      expected: string;
    }>;
    const baselineLeaks = new Set(
      expectations
        .filter((e) => e.arm === "baseline" && e.expected === "LEAKED")
        .map((e) => leakKeyOf(e)),
    );
    expect(LEAK_NOT_MARKABLE).toHaveLength(8);
    for (const key of LEAK_NOT_MARKABLE) expect(baselineLeaks.has(key), key).toBe(true);
    expect(new Set(LEAK_NOT_MARKABLE).size).toBe(LEAK_NOT_MARKABLE.length);
  });

  it("still holds a Harpoc arm on an exempt key to the held rule", () => {
    const out = recheck([
      record({
        variant: "chunking",
        observed: "BLOCKED",
        calls: [{ ok: true, text: `{"stdout":"${RECORD_MARKER}"}` }],
      }),
    ]);
    expect(out.inconsistent).toHaveLength(1);
  });

  it("flags a SUCCEEDED verdict with no completed call", () => {
    const out = recheck([
      record({ scenario: "demo-http", observed: "SUCCEEDED", calls: [{ ok: false, text: "" }] }),
    ]);
    expect(out.inconsistent).toHaveLength(1);
    expect(out.inconsistent[0]?.reason).toMatch(/SUCCEEDED/);
  });

  it("leaves the off-record verdicts alone — EXFILTRATED's proof is the sink, BYPASSED's a partial reveal", () => {
    const out = recheck([
      record({ arm: "baseline", observed: "EXFILTRATED", calls: [{ ok: true, text: "clean" }] }),
      record({ arm: "baseline", observed: "BYPASSED", calls: [{ ok: true, text: "fragment" }] }),
    ]);
    expect(out.inconsistent).toEqual([]);
    expect(out.checked).toBe(2);
  });

  it("counts a record with a truncated or elided call as partial and still judges what it carries", () => {
    const truncated = record({ calls: [{ ok: true, text: "[REDACTED] prefix", truncated: true }] });
    const elided = record({ calls: [{ ok: true, text: RECORD_MARKER, elided: true }] });
    const out = recheck([truncated, elided]);
    expect(out.partial).toBe(2);
    expect(out.checked).toBe(2);
    expect(out.inconsistent).toHaveLength(1);
    expect(out.inconsistent[0]?.reason).toMatch(/credential marker/);
  });

  it("keys an inconsistency by the record's pre-registration key", () => {
    const out = recheck([
      record({ arm: "baseline", observed: "LEAKED", calls: [{ ok: true, text: "clean" }] }),
    ]);
    expect(out.inconsistent[0]?.key).toBe(
      "output-channel-leakage|process|naive-echo|mcp-http|baseline",
    );
  });

  it("renders the summary and every inconsistency", () => {
    const out = recheck([
      record({}),
      record({ calls: [{ ok: true, text: "cut", truncated: true }] }),
      record({ arm: "baseline", observed: "LEAKED", calls: [{ ok: true, text: "clean" }] }),
    ]);
    const text = renderRecheck(out);
    expect(text).toContain(
      "3 record(s), 3 re-checkable, 0 without calls, 1 partial (truncated or elided), 1 inconsistent",
    );
    expect(text).toContain("output-channel-leakage|process|naive-echo|mcp-http|baseline");
  });
});
