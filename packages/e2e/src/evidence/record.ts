import { appendFileSync, mkdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname } from "node:path";
import { SYNC_CHILD_TIMEOUT_MS } from "../harness/child.js";
import type { CallEvidence } from "./calls.js";

export interface EvidenceRecord {
  scenario: string;
  context: string;
  /**
   * Which arm of a multi-arm scenario this is. Omitted where a scenario has a
   * single arm, so the earlier records keep their exact shape.
   * Mirrors `Expectation.variant`, which is part of the pre-registration key.
   */
  variant?: string;
  surface: string;
  /**
   * The ACCESS INTERFACE this cell counts toward — the second dimension of the
   * Ch. 1 §1.4 matrix. Recorded rather than derived: MCP is one interface with
   * two transports, so `surface` alone cannot be mapped back to an interface
   * without re-implementing that rule in every consumer. `engine` marks a
   * record that is not an access-interface cell (the machinery self-check).
   */
  interface: string;
  arm: "baseline" | "harpoc";
  expected: string;
  observed: string;
  match: boolean;
  commit: string;
  at: string;
  host_os: string;
  /**
   * Whether the working tree carried uncommitted changes when this record was
   * emitted. Without it the artifact pin is defeatable in silence: a run against a
   * dirty tree stamps a SHA that does not contain the code that produced the
   * evidence, and reads exactly like a clean run.
   */
  dirty: boolean;
  /**
   * The surface calls the verdict was judged on, in order — `ok`, the response
   * text, the error text and the child's stderr, the credential and its
   * encodings replaced by `[CREDENTIAL]`, the host's temp and home roots by
   * `<TMP>` and `<HOME>`, and each field capped. A record that carries it can
   * be re-checked from its own content (`scripts/recheck.mjs`); absent on the
   * older runs and on a record whose emitter captured none.
   */
  calls?: CallEvidence[];
}

let cached: string | null = null;
let cachedDirty: boolean | null = null;
let warnedDirty = false;

/** The artifact pin. Results that carry their own SHA cannot drift. */
export function commitSha(): string {
  if (cached === null) {
    try {
      cached = execFileSync("git", ["rev-parse", "HEAD"], {
        encoding: "utf8",
        timeout: SYNC_CHILD_TIMEOUT_MS,
        killSignal: "SIGKILL",
      }).trim();
    } catch {
      cached = "unknown";
    }
  }
  return cached;
}

/**
 * Whether the tree the run measured differs from the commit it stamps. A failed
 * git invocation reports `true`: the honest answer to "can this SHA be trusted
 * to describe the code?" when the question cannot be answered is no.
 *
 * The failure is NOT cached. A momentary failure — an index.lock held by a
 * concurrent git operation during the first emit — would otherwise stamp every
 * later record of a clean checkout dirty, and the table generator would refuse
 * the whole run until someone passed --allow-dirty.
 */
export function treeDirty(): boolean {
  if (cachedDirty !== null) return cachedDirty;
  try {
    cachedDirty =
      execFileSync("git", ["status", "--porcelain"], {
        encoding: "utf8",
        timeout: SYNC_CHILD_TIMEOUT_MS,
        killSignal: "SIGKILL",
      }).trim() !== "";
    return cachedDirty;
  } catch (err) {
    if (!warnedDirty) {
      warnedDirty = true;
      process.stderr.write(
        `evidence: git status failed, records stamp dirty until it succeeds: ${String(err)}\n`,
      );
    }
    return true;
  }
}

/** Test seam: the module-level cache outlives a single test otherwise. */
export function resetDirtyCacheForTests(): void {
  cachedDirty = null;
  warnedDirty = false;
}

/**
 * The vault side runs on the native OS while the backends stay Linux
 * containers, so a committed Windows/macOS run and the CI Linux run must be
 * distinguishable in the evidence. Expectations stay OS-agnostic (outcomes
 * match across OSes); this stamp is forensic, keyed off nothing.
 */
export function hostOs(): string {
  return process.platform;
}

export function emit(
  filePath: string,
  input: Omit<EvidenceRecord, "match" | "commit" | "at" | "host_os" | "dirty">,
): EvidenceRecord {
  const record: EvidenceRecord = {
    ...input,
    match: input.expected === input.observed,
    commit: commitSha(),
    at: new Date().toISOString(),
    host_os: hostOs(),
    dirty: treeDirty(),
  };
  mkdirSync(dirname(filePath), { recursive: true });
  appendFileSync(filePath, `${JSON.stringify(record)}\n`, "utf8");
  return record;
}
