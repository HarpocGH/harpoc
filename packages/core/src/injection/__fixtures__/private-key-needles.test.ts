import { describe, expect, it } from "vitest";
import { ownKeyNeedles, privateKeyNeedles } from "./private-key-needles.js";
import { generateEd25519HostKeys } from "./ssh2-host-keys.js";

/** What two unencrypted Ed25519 containers of OpenSSH's have in common: all that stands in front of the public key. */
const SHARED_HEAD_CHARS = 82;
const RUN_CHARS = 64;

interface MadeKey {
  pem: string;
  /** The armor's base64, as it is written and in one line. */
  written: string;
  body: string;
}

function madeKey(): MadeKey {
  const pem = generateEd25519HostKeys().private;
  const lines = pem.split("\n").filter((line) => line !== "" && !line.startsWith("-----"));
  return { pem, written: lines.join("\n"), body: lines.join("") };
}

const everyRun = (text: string): string[] =>
  Array.from({ length: text.length - RUN_CHARS + 1 }, (_, at) => text.slice(at, at + RUN_CHARS));

describe("ownKeyNeedles — the forms of an Ed25519 container that a scan finds a leak of it by", () => {
  it("every 64 characters behind the shared head are among them, across a line end and in one line", () => {
    const { pem, written, body } = madeKey();
    const needles = new Set(ownKeyNeedles(pem));
    const lineEndsInHead = written.slice(0, SHARED_HEAD_CHARS + 1).split("\n").length - 1;
    const asWritten = everyRun(written.slice(SHARED_HEAD_CHARS + lineEndsInHead));
    const joined = everyRun(body.slice(SHARED_HEAD_CHARS));
    const acrossALineEnd = asWritten.filter((run) => run.includes("\n"));
    expect(lineEndsInHead).toBe(1);
    expect([acrossALineEnd.length > RUN_CHARS, joined.length > RUN_CHARS]).toEqual([true, true]);

    expect(needles.has(pem)).toBe(true);
    expect(asWritten.every((run) => needles.has(run))).toBe(true);
    expect(joined.every((run) => needles.has(run))).toBe(true);
  });

  it("none lies in the head that another key's container shares, though a form of privateKeyNeedles does", () => {
    const own = madeKey();
    const head = own.body.slice(0, SHARED_HEAD_CHARS);
    expect(madeKey().body.startsWith(head)).toBe(true);
    const inHead = (needle: string): boolean => head.includes(needle);

    expect(privateKeyNeedles(own.pem).some(inHead)).toBe(true);
    expect(ownKeyNeedles(own.pem).some(inHead)).toBe(false);
  });

  it("none is found in another key's file, as it is written or in one line", () => {
    const [own, other] = [madeKey(), madeKey()];
    const elsewhere = (needle: string): boolean =>
      other.pem.includes(needle) || other.body.includes(needle);

    expect(privateKeyNeedles(own.pem).some(elsewhere)).toBe(true);
    expect(ownKeyNeedles(own.pem).some(elsewhere)).toBe(false);
  });
});
