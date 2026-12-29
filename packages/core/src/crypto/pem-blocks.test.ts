import { createPrivateKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { allZero } from "@harpoc/test-utils";
import { describe, expect, it } from "vitest";
import { takeFromBlocks, withTextForNode } from "./pem-blocks.js";

const TAKE_FAILURE = "harpoc-block-take-3f1a";

/** An ed25519 key's PKCS#8: its base64 is one full line of 64 characters. */
const KEY = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "der" });
const LINE = KEY.toString("base64");
const RSA_KEY = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey.export({
  type: "pkcs8",
  format: "der",
});

const block = (body: string, label = "PRIVATE KEY", ending = label): string =>
  `-----BEGIN ${label}-----\n${body}\n-----END ${ending}-----\n`;

/** The bytes of each block handed on, taken while they stand, and whether each buffer is zero afterwards. */
function read(text: string): { bytes: string[]; zero: boolean[] } {
  const seen: { bytes: string; buffer: Buffer }[] = [];
  takeFromBlocks(Buffer.from(text), (bytes) => {
    seen.push({ bytes: bytes.toString("hex"), buffer: bytes });
    return undefined;
  });
  return { bytes: seen.map(({ bytes }) => bytes), zero: seen.map(({ buffer }) => allZero(buffer)) };
}

function nodeReads(text: string): boolean {
  try {
    createPrivateKey({ key: Buffer.from(text), format: "pem" });
    return true;
  } catch {
    return false;
  }
}

describe("takeFromBlocks", () => {
  it("hands on each block under a private key's label, its base64 decoded, in a buffer that is zero behind it: with its label where the decoder reads a key under it, without one where the older reader alone can take it, and none under another label", () => {
    const blocks = [
      { label: "PRIVATE KEY", told: "PRIVATE KEY" },
      { label: "ec PRIVATE KEY", told: undefined },
      { label: "Dsa PRIVATE KEY", told: undefined },
      { label: "OLD PRIVATE KEY", told: undefined },
      { label: "CERTIFICATE" },
      { label: "PUBLIC KEY" },
      { label: "EC private key" },
      { label: "EC PRIVATE KEY BLOCK" },
      { label: "PRIVATE KEYS" },
      { label: "EC PARAMETERS", told: "EC PARAMETERS" },
    ].map((entry) => ({ ...entry, bytes: randomBytes(50) }));
    const text = blocks.map(({ label, bytes }) => block(bytes.toString("base64"), label)).join("");
    const handed = blocks.filter((entry) => "told" in entry);
    const labels: (string | undefined)[] = [];
    const ends: number[] = [];

    takeFromBlocks(Buffer.from(text), (_, label, end) => {
      labels.push(label);
      ends.push(end);
      return undefined;
    });

    expect(labels).toEqual(handed.map(({ told }) => told));
    expect(ends).toEqual(
      handed.map(({ label }) => text.indexOf(`-----END ${label}-----\n`) + label.length + 15),
    );
    expect(read(text)).toEqual({
      bytes: handed.map(({ bytes }) => bytes.toString("hex")),
      zero: handed.map(() => true),
    });
  });

  it("answers what the first block that is taken gives, no other block handed on behind it, each buffer zero", () => {
    const buffers: Buffer[] = [];

    const taken = takeFromBlocks(Buffer.from(block("AAEC").repeat(3)), (bytes) => {
      buffers.push(bytes);
      return buffers.length === 2 ? "the second" : undefined;
    });

    expect(taken).toBe("the second");
    expect(buffers.map(allZero)).toEqual([true, true]);
  });

  it("a block's buffer is zero where taking it throws", () => {
    let held: Buffer | undefined;

    expect(() =>
      takeFromBlocks(Buffer.from(block("AAEC")), (bytes) => {
        held = bytes;
        throw new Error(TAKE_FAILURE);
      }),
    ).toThrow(TAKE_FAILURE);
    expect(allZero(held as Buffer)).toBe(true);
  });

  it.each([
    { what: "many BEGIN lines that share an END line", shared: "AA==\n", ends: 1, handed: 1 },
    { what: "many BEGIN lines alone that share an END line", shared: "", ends: 1, handed: 0 },
    { what: "many BEGIN lines without an END line", shared: "AA==\n", ends: 0, handed: 0 },
  ])("$what begin one block at most: $handed is handed on", ({ shared, ends, handed }) => {
    const text =
      `-----BEGIN PRIVATE KEY-----\n${shared}`.repeat(1000) +
      "-----END PRIVATE KEY-----\n".repeat(ends);

    expect(read(text).bytes).toHaveLength(handed);
  });

  it.each([
    {
      what: "blanks at a line's end",
      text: block(`${LINE} \r`).replace("KEY-----", "KEY----- \t"),
    },
    { what: "a header of ten characters", text: block(`abcdefgh:\n\n${LINE}`) },
    { what: "a byte order mark", text: `\ufeff${block(LINE)}` },
    {
      what: "a byte order mark behind a block",
      text: `${block("AAEC")}\ufeff${block(LINE)}`,
      of: 2,
    },
    { what: "a dash behind the base64", text: block(`${LINE}-${LINE}`) },
    { what: "a colon behind a header's end", text: block(`\n${LINE}\n-:`) },
    { what: "a label cut by a NUL", text: block(LINE, "PRIVATE KEY\0 of a name", "PRIVATE KEY") },
    { what: "a line cut by a NUL", text: block(`${LINE.slice(0, 8)}\0 no more\n${LINE.slice(8)}`) },
    { what: "a long header line", text: block(`\0${"x".repeat(253)}\n\n${LINE}`) },
    { what: "a blank line read as two", text: block(`${" ".repeat(300)}\n${LINE}`) },
    { what: "a dash line that is no END line", text: block(`${LINE}\n-----END \0`) },
    {
      what: "base64 on the line of its label",
      text: block(LINE).replace("KEY-----\n", `KEY-----${" ".repeat(227)}`),
    },
    { what: "text in front and behind", text: `a line\n${block(LINE)}a line\n` },
    { what: "a block given up in front", text: `-----BEGIN PRIVATE KEY-----\n\n\n${block(LINE)}` },
  ])("$what: the block's bytes are read, as node reads a key from the text", ({ text, of = 1 }) => {
    expect(nodeReads(text)).toBe(true);
    expect(read(text).bytes).toHaveLength(of);
    expect(read(text).bytes.at(-1)).toBe(KEY.toString("hex"));
  });

  it("a header and full lines, and base64 that ends in padding: the bytes are read, as node reads a key from the text", () => {
    const lines = (RSA_KEY.toString("base64").match(/.{1,64}/g) as string[]).join("\n");
    const longer = Buffer.concat([KEY, Buffer.alloc(1)]);

    for (const [text, bytes] of [
      [block(`\n${lines}`), RSA_KEY],
      [block(longer.toString("base64")), longer],
    ] as const) {
      expect(nodeReads(text)).toBe(true);
      expect(read(text).bytes).toEqual([bytes.toString("hex")]);
    }
  });

  it.each([
    { what: "no END line", text: `-----BEGIN PRIVATE KEY-----\n${LINE}\n` },
    { what: "another label's END line", text: block(LINE, "PRIVATE KEY", "EC PRIVATE KEY") },
    { what: "nothing in it", text: "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n" },
    { what: "two blank lines", text: block(`\n\n${LINE}`) },
    { what: "a colon behind a NUL", text: block(`${LINE}\n\0:`) },
    { what: "a colon behind a dash", text: block(`${LINE}\n-----x: y`) },
    {
      what: "a colon behind the END line's label",
      text: block(LINE).replace(/-----\n$/, "-----\0:\n"),
    },
    { what: "a blank line behind its base64", text: block(`${LINE}\n`) },
    { what: "a byte order mark on a later line", text: `a line\n\ufeff${block(LINE)}` },
    { what: "a header and a longer line", text: block(`\n${LINE}AAAA`) },
    {
      what: "a header and a short line first",
      text: block(`\n${LINE.slice(0, 8)}\n${LINE.slice(8)}`),
    },
    { what: "a character of no base64", text: block(LINE.replace(/^(.{9})/, "$1*")) },
    { what: "base64 behind its padding", text: block(`${LINE.slice(0, 62)}==AAAA`) },
    { what: "three padding characters", text: block(`${LINE}A===`) },
    { what: "base64 cut in a group", text: block(LINE.slice(0, -1)) },
  ])("$what: no block is handed on, as node reads no key from the text", ({ text }) => {
    expect(nodeReads(text)).toBe(false);
    expect(read(text)).toEqual({ bytes: [], zero: [] });
  });

  it.each([
    { label: "PRIVATE KEY", node: false },
    { label: "ANY PRIVATE KEY", node: false },
    { label: "EC PARAMETERS", node: true },
    { label: "OLD PRIVATE KEY", node: true },
    { label: "CERTIFICATE", node: true },
  ])(
    "a longer header under $label throws, whether or not node reads the key behind it ($node)",
    ({ label, node }) => {
      const text = block(`Comment: a key\n\n${LINE}`, label) + block(LINE);

      expect(nodeReads(text)).toBe(node);
      expect(() => read(text)).toThrow(/header/);
    },
  );

  it("a header of eleven characters is a longer one", () => {
    const text = block(`abcdefghi:\n\n${LINE}`);

    expect(nodeReads(text)).toBe(false);
    expect(() => read(text)).toThrow(/header/);
  });

  it("bytes above ASCII at a line's end are dropped, which an OpenSSL of an unsigned char does not do", () => {
    expect(read(block(`${LINE}\u00e9`)).bytes).toEqual([KEY.toString("hex")]);
  });
});

describe("withTextForNode", () => {
  const NO_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";

  it("hands on a block of no key and then the text up to the given end, in a buffer of its own that is zero once it is used, where the use throws too", () => {
    const text = `a line\n${block(LINE)}${block("AAEC")}`;
    const pem = Buffer.from(text);
    const end = text.indexOf(block("AAEC"));
    let held: Buffer | undefined;

    const seen = withTextForNode(pem, end, (handed) => {
      held = handed;
      return handed.toString("latin1");
    });

    expect(seen === NO_KEY_BLOCK + text.slice(0, end)).toBe(true);
    expect(allZero(held as Buffer)).toBe(true);
    expect(pem.toString("latin1") === text).toBe(true);

    expect(() =>
      withTextForNode(pem, end, (handed) => {
        held = handed;
        throw new Error(TAKE_FAILURE);
      }),
    ).toThrow(TAKE_FAILURE);
    expect(allZero(held as Buffer)).toBe(true);
  });

  it.each([
    { what: "a key alone", text: block(LINE) },
    { what: "a byte order mark in front", text: `\ufeff${block(LINE)}` },
    { what: "lines in front", text: `a line\n-----END PRIVATE KEY-----\n${block(LINE)}` },
  ])("node reads from it the key it reads from the text: $what", ({ text }) => {
    const pem = Buffer.from(text);
    const der = (key: ReturnType<typeof createPrivateKey>): string =>
      key.export({ type: "pkcs8", format: "der" }).toString("hex");

    const read = withTextForNode(pem, pem.length, (handed) =>
      der(createPrivateKey({ key: handed, format: "pem" })),
    );

    expect(read === der(createPrivateKey({ key: pem, format: "pem" }))).toBe(true);
  });
});
