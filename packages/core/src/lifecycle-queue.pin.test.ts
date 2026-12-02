import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { VaultEngine } from "./vault-engine.js";

/**
 * A key is installed or wiped only in a turn of the lifecycle queue or in a synchronous
 * seal, and a turn is an inline closure of its method: a turn that called another queued
 * method would wait for itself. The seal count is written by `lock` and `destroy` alone, and
 * an install's last test of it is synchronous with its `vault.unlock` row and its turn to
 * unlocked.
 */
const QUEUED = [
  "initVault",
  "unlockFromSlot",
  "loadSession",
  "lock",
  "destroy",
  "changePassword",
  "sessionMonitorTick",
];
const SYNC_SEALS = ["wipeKeys", "sealExpired", "sealAfterFailedSessionWrite"];
const ENTRIES = ["unlock", "unlockWithKey"];

const INSTALLS = ["initVault", "unlockFromSlot", "loadSession"];
const ROW_WRITERS = ["initVault", "unlockFromSlot"];
const SEAL_COUNTERS = ["destroy", "lock"];

const KEY_WRITE = /this\.(?:kek|jwtKey|auditKey)\s*(?:\?\?|\|\||&&)?=(?!=)|this\.wipeKeys\(/;
const SEAL_COUNT_WRITE =
  /this\.sealRequests\s*(?:\+\+|--|(?:\*\*|<<|>>>?|\?\?|\|\||&&|[-+*/%&|^])?=(?!=))|(?:\+\+|--)\s*this\.sealRequests\b/;
const SEAL_TEST = /giveWay\(\)|this\.sealRequests !== requests/g;
const MODIFIERS = "(?:(?:private|protected|public|static|async|override|get|set)\\s+)*";

const SOURCE = readFileSync(new URL("./vault-engine.ts", import.meta.url), "utf8");
const CLASS_START = SOURCE.indexOf("export class VaultEngine {");
const CLASS_TEXT = SOURCE.slice(CLASS_START, SOURCE.indexOf("\n}", CLASS_START));
const NAMES = Object.getOwnPropertyNames(VaultEngine.prototype);

function headsOf(name: string): number[] {
  const head = new RegExp(`^  ${MODIFIERS}${name}\\s*(?:<[^\\n]*?>)?\\(`, "gm");
  return [...CLASS_TEXT.matchAll(head)].map((match) => match.index);
}

function withoutComments(text: string): string {
  return text.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");
}

/** Each method's text from its head to the next head; the fields before the first. */
function methodBodies(): Map<string, string> {
  const heads = NAMES.flatMap((name) => headsOf(name).map((at) => ({ name, at }))).sort(
    (a, b) => a.at - b.at,
  );
  const bodies = new Map<string, string>([
    ["(fields)", withoutComments(CLASS_TEXT.slice(0, heads[0]?.at ?? CLASS_TEXT.length))],
  ]);
  heads.forEach(({ name, at }, i) => {
    bodies.set(name, withoutComments(CLASS_TEXT.slice(at, heads[i + 1]?.at ?? CLASS_TEXT.length)));
  });
  return bodies;
}

const calls = (body: string, name: string): boolean => body.includes(`this.${name}(`);

describe("the lifecycle queue's shape in vault-engine.ts", () => {
  it("every method of the prototype has one head in the class text, every listed name a method", () => {
    expect(CLASS_START).toBeGreaterThanOrEqual(0);
    expect(NAMES.filter((name) => headsOf(name).length !== 1)).toEqual([]);
    expect([...QUEUED, ...SYNC_SEALS, ...ENTRIES].filter((name) => !NAMES.includes(name))).toEqual(
      [],
    );
  });

  it("every body that assigns a key field or calls wipeKeys is queued or a synchronous seal", () => {
    const writers = [...methodBodies()]
      .filter(([, body]) => KEY_WRITE.test(body))
      .map(([name]) => name);

    expect(writers.filter((name) => !QUEUED.includes(name) && !SYNC_SEALS.includes(name))).toEqual(
      [],
    );
  });

  it("every queued body runs in runLifecycle", () => {
    const bodies = methodBodies();

    expect(QUEUED.filter((name) => !calls(bodies.get(name) ?? "", "runLifecycle"))).toEqual([]);
  });

  it("no queued body calls a queued method, itself included, nor unlock or unlockWithKey", () => {
    const bodies = methodBodies();
    const offenders = QUEUED.flatMap((name) =>
      [...QUEUED, ...ENTRIES]
        .filter((called) => calls(bodies.get(name) ?? "", called))
        .map((called) => `${name} calls ${called}`),
    );

    expect(offenders).toEqual([]);
  });

  it("the seal count is written by lock and destroy alone", () => {
    const writers = [...methodBodies()]
      .filter(([, body]) => SEAL_COUNT_WRITE.test(body))
      .map(([name]) => name);

    expect(writers.sort()).toEqual(SEAL_COUNTERS);
  });

  it("an install's last seal test stands before its vault.unlock row and its turn to unlocked, with no await between", () => {
    const bodies = methodBodies();
    const spans = INSTALLS.map((name) => {
      const body = bodies.get(name) ?? "";
      const last = Math.max(-1, ...[...body.matchAll(SEAL_TEST)].map((match) => match.index));
      const unlocked = body.indexOf("this.state = VaultState.UNLOCKED");
      const row = body.indexOf("AuditEventType.VAULT_UNLOCK");
      return { name, last, unlocked, row, between: body.slice(last, Math.max(row, unlocked)) };
    });

    expect(
      spans
        .filter(
          ({ name, last, unlocked, row }) =>
            last < 0 ||
            unlocked < last ||
            (ROW_WRITERS.includes(name) ? row < last : row >= 0 && row < last),
        )
        .map(({ name }) => name),
    ).toEqual([]);
    expect(
      spans.filter(({ between }) => /\bawait\b/.test(between)).map(({ name }) => name),
    ).toEqual([]);
  });
});
