import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { VaultEngine } from "./vault-engine.js";

/**
 * A key is installed or wiped only in a turn of the lifecycle queue or in a synchronous
 * seal, and a turn is an inline closure of its method: a turn that called another queued
 * method would wait for itself. The seal count is written by `lock` and `destroy` alone, and
 * an install's last test of it is synchronous with its `vault.unlock` row and its turn to
 * unlocked. A text sees a key field only as `this.<field>` in a body it can name, so the class
 * holds no element access of `this`, no `Object.assign(this`, no alias of `this` or of a queued
 * method, and after its first method no member off the prototype.
 */
const QUEUED = [
  "initVault",
  "unlockFromSlot",
  "loadSession",
  "lock",
  "destroy",
  "changePassword",
  "sessionMonitorTick",
  "eraseAfterLazySeal",
];
const SYNC_SEALS = ["wipeKeys", "sealExpired", "sealAfterFailedSessionWrite"];
const ENTRIES = ["unlock", "unlockWithKey"];

const INSTALLS = ["initVault", "unlockFromSlot", "loadSession"];
const ROW_WRITERS = ["initVault", "unlockFromSlot"];
const SEAL_COUNTERS = ["destroy", "lock"];
const KEY_READERS = [
  "assertUnlockedWithoutSlide",
  "holdsSession",
  "initManagers",
  "initVault",
  "loadSession",
  "signJwt",
  "unlockFromSlot",
  "verifyJwt",
  "wipeKeys",
  "writeNewSession",
];
const OFF_PROTOTYPE: string[] = [];
const REFUSED = ["this[", "Object.assign(this", "= this;", "= this,"];

const KEY_WRITE = /this\.(?:kek|jwtKey|auditKey)\s*(?:\?\?|\|\||&&)?=(?!=)|this\.wipeKeys\(/;
const KEY_READ = /this\.(?:kek|jwtKey|auditKey)\b/;
const SEAL_COUNT_WRITE =
  /this\.sealRequests\s*(?:\+\+|--|(?:\*\*|<<|>>>?|\?\?|\|\||&&|[-+*/%&|^])?=(?!=))|(?:\+\+|--)\s*this\.sealRequests\b/;
const SEAL_TEST = /giveWay\(\)|this\.sealRequests !== requests/g;
const UNCALLED = new RegExp(`\\.(${[...QUEUED, ...ENTRIES].join("|")})\\b(?!\\()`, "g");
const MODIFIERS =
  "(?:(?:private|protected|public|static|async|override|readonly|declare|accessor|get|set)\\s+)*";
const MEMBER_HEAD = new RegExp(
  `^  ${MODIFIERS}\\*?(#?[\\w$]+|\\[[^\\]\\n]*\\]|"[^"\\n]*"|'[^'\\n]*') *[?!]? *(?:<[^\\n]*?>)? *[(:=;]`,
  "gm",
);

const SOURCE = readFileSync(new URL("./vault-engine.ts", import.meta.url), "utf8");
const CLASS_START = SOURCE.indexOf("export class VaultEngine {");
const CLASS_TEXT = SOURCE.slice(CLASS_START, SOURCE.indexOf("\n}", CLASS_START));
const NAMES = Object.getOwnPropertyNames(VaultEngine.prototype);

function headsOf(text: string, name: string): number[] {
  const head = new RegExp(`^  ${MODIFIERS}${name}\\s*(?:<[^\\n]*?>)?\\(`, "gm");
  return [...text.matchAll(head)].map((match) => match.index);
}

function withoutComments(text: string): string {
  return text.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");
}

/** Every member head from the first method of the prototype on, a field's and an accessor's among them. */
function membersOf(text: string): { name: string; at: number }[] {
  const heads = [...text.matchAll(MEMBER_HEAD)].map((match) => ({
    name: match[1] as string,
    at: match.index,
  }));
  const first = heads.findIndex(({ name }) => NAMES.includes(name));
  return first < 0 ? [] : heads.slice(first);
}

/** Each member's text from its head to the next member head of any name; the fields before the first method. */
function bodiesOf(text: string): Map<string, string> {
  const members = membersOf(text);
  const bodies = new Map<string, string>([
    ["(fields)", withoutComments(text.slice(0, members[0]?.at ?? text.length))],
  ]);
  members.forEach(({ name, at }, i) => {
    const body = withoutComments(text.slice(at, members[i + 1]?.at ?? text.length));
    bodies.set(name, `${bodies.get(name) ?? ""}${body}`);
  });
  return bodies;
}

const calls = (body: string, name: string): boolean => body.includes(`this.${name}(`);

const matching = (text: string, test: RegExp): string[] =>
  [...bodiesOf(text)].filter(([, body]) => test.test(body)).map(([name]) => name);

function headless(text: string): string[] {
  return NAMES.filter((name) => headsOf(text, name).length !== 1);
}

function unlistedKeyWriters(text: string): string[] {
  return matching(text, KEY_WRITE).filter(
    (name) => !QUEUED.includes(name) && !SYNC_SEALS.includes(name),
  );
}

function turnsOutsideTheQueue(text: string): string[] {
  const bodies = bodiesOf(text);
  return QUEUED.filter((name) => !calls(bodies.get(name) ?? "", "runLifecycle"));
}

function queuedCalls(text: string): string[] {
  const bodies = bodiesOf(text);
  return QUEUED.flatMap((name) =>
    [...QUEUED, ...ENTRIES]
      .filter((called) => calls(bodies.get(name) ?? "", called))
      .map((called) => `${name} calls ${called}`),
  );
}

function sealCountWriters(text: string): string[] {
  return matching(text, SEAL_COUNT_WRITE).sort();
}

function installsOutOfOrder(text: string): { misplaced: string[]; awaited: string[] } {
  const bodies = bodiesOf(text);
  const spans = INSTALLS.map((name) => {
    const body = bodies.get(name) ?? "";
    const last = Math.max(-1, ...[...body.matchAll(SEAL_TEST)].map((match) => match.index));
    const unlocked = body.indexOf("this.state = VaultState.UNLOCKED");
    const row = body.indexOf("AuditEventType.VAULT_UNLOCK");
    return { name, last, unlocked, row, between: body.slice(last, Math.max(row, unlocked)) };
  });
  return {
    misplaced: spans
      .filter(
        ({ name, last, unlocked, row }) =>
          last < 0 ||
          unlocked < last ||
          (ROW_WRITERS.includes(name) ? row < last : row >= 0 && row < last),
      )
      .map(({ name }) => name),
    awaited: spans.filter(({ between }) => /\bawait\b/.test(between)).map(({ name }) => name),
  };
}

function keyReaders(text: string): string[] {
  return matching(text, KEY_READ).sort();
}

function refusedForms(text: string): string[] {
  return REFUSED.filter((form) => text.includes(form));
}

function uncalledQueuedNames(text: string): string[] {
  return [...withoutComments(text).matchAll(UNCALLED)].map((match) => match[1] as string);
}

function offPrototype(text: string): string[] {
  return membersOf(text)
    .map(({ name }) => name)
    .filter((name) => !NAMES.includes(name));
}

/** A copy of the class text with `line` planted on its own before the line that holds `anchor`. */
function planted(anchor: string, line: string): string {
  const at = CLASS_TEXT.indexOf(anchor);
  if (at < 0) throw new Error(`the class text holds no ${anchor}`);
  const start = CLASS_TEXT.lastIndexOf("\n", at) + 1;
  return `${CLASS_TEXT.slice(0, start)}${line}\n${CLASS_TEXT.slice(start)}`;
}

const IN_GET_STATE = "    return this.state;";
const BEFORE_WRITE_NEW_SESSION = "  private async writeNewSession(";

describe("the lifecycle queue's shape in vault-engine.ts", () => {
  it("every method of the prototype has one head in the class text, every listed name a method", () => {
    expect(CLASS_START).toBeGreaterThanOrEqual(0);
    expect(headless(CLASS_TEXT)).toEqual([]);
    expect([...QUEUED, ...SYNC_SEALS, ...ENTRIES].filter((name) => !NAMES.includes(name))).toEqual(
      [],
    );
  });

  it("every body that assigns a key field or calls wipeKeys is queued or a synchronous seal", () => {
    expect(unlistedKeyWriters(CLASS_TEXT)).toEqual([]);
  });

  it("every queued body runs in runLifecycle", () => {
    expect(turnsOutsideTheQueue(CLASS_TEXT)).toEqual([]);
  });

  it("no queued body calls a queued method, itself included, nor unlock or unlockWithKey", () => {
    expect(queuedCalls(CLASS_TEXT)).toEqual([]);
  });

  it("the seal count is written by lock and destroy alone", () => {
    expect(sealCountWriters(CLASS_TEXT)).toEqual(SEAL_COUNTERS);
  });

  it("an install's last seal test stands before its vault.unlock row and its turn to unlocked, with no await between", () => {
    expect(installsOutOfOrder(CLASS_TEXT)).toEqual({ misplaced: [], awaited: [] });
  });

  it("every body that reads a key field stands in KEY_READERS, and every name there reads one", () => {
    expect(keyReaders(CLASS_TEXT)).toEqual(KEY_READERS);
  });

  it("the class text holds no element access of this, no Object.assign(this and no alias of this", () => {
    expect(refusedForms(CLASS_TEXT)).toEqual([]);
  });

  it("every queued name, and unlock and unlockWithKey, stands with its call's (", () => {
    expect(uncalledQueuedNames(CLASS_TEXT)).toEqual([]);
  });

  it("a body ends at the next member head of any name, and every member from the first method on is the prototype's or stands in OFF_PROTOTYPE", () => {
    expect(offPrototype(CLASS_TEXT)).toEqual(OFF_PROTOTYPE);
  });
});

describe("each check of the class text refuses a line planted in a copy of it", () => {
  it("a key wiped in place in getState is a key reader KEY_READERS does not hold", () => {
    expect(keyReaders(planted(IN_GET_STATE, "    wipeBuffer(this.kek);"))).toEqual(
      [...KEY_READERS, "getState"].sort(),
    );
  });

  it.each([
    ['    wipeBuffer(this["kek"]);', "this["],
    ["    Object.assign(this, { kek });", "Object.assign(this"],
    ["    const self = this;", "= this;"],
    ["    const { kek } = this, held = kek !== null;", "= this,"],
  ])("%s is refused as %s", (line, form) => {
    expect(refusedForms(planted(IN_GET_STATE, line))).toEqual([form]);
  });

  it("a queued method's name without its call is refused", () => {
    expect(uncalledQueuedNames(planted(IN_GET_STATE, "    const turn = this.lock;"))).toEqual([
      "lock",
    ]);
  });

  it("a field declared between two methods is a member of its own, off the prototype, and its key write is its own", () => {
    const text = planted(
      BEFORE_WRITE_NEW_SESSION,
      "  private readonly sealNow = (): void => this.wipeKeys();",
    );

    expect(offPrototype(text)).toEqual(["sealNow"]);
    expect(unlistedKeyWriters(text)).toEqual(["sealNow"]);
  });
});
