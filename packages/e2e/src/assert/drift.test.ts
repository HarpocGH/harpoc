import { describe, it, expect } from "vitest";
import { redactSecretEncodings } from "@harpoc/core";
import { scan } from "./scan.js";

/**
 * The vault redacts; the harness detects. This package keeps the two
 * implementations separate so the measurement can falsify the product — but
 * separate implementations drift, and drift in ONE direction is fatal: a form
 * the vault redacts that the harness cannot see means every `BLOCKED` verdict
 * about that form is unfalsifiable.
 *
 * So the invariant is a superset relation, not equality, and the difference is
 * pinned rather than forbidden.
 *
 * `@harpoc/core` resolves to its BUILT `dist/`, not its TypeScript source:
 * `run-e2e.mjs` has no build step of its own, and `turbo.json` wires `build`
 * as a dependency of `test` but NOT of `test:e2e`. Editing
 * `output-sanitizer.ts`/`escape-tolerant.ts` and running this file locally
 * without first `pnpm --filter @harpoc/core build` silently measures the OLD
 * sanitizer and can pass or fail for the wrong reason. CI is safe — the e2e
 * workflow builds before it tests.
 */

/** Stored with LF, with CR LF, with both, and one line with a final line end: their lists differ. */
const LINED_SECRETS = [
  "line-one-Zq7\nline-two-k3y\nline-three-9x\n",
  "line-one-Zq7\r\nline-two-k3y\r\nline-three-9x\r\n",
  "line-one-Zq7\nline-two-k3y\r\nline-three-9x",
  "one-line-token-0123\n",
  "deadbeef02\r\n", // without its final line end it is hex-shaped: the vault redacts that in upper case too
];

const SECRETS = [
  "plain-ascii-token",
  "sk-live/abc+def", // solidus and plus: PHP escapes one, base64url the other
  'quote"and\\backslash', // the V8 convention's own case
  "sk-tür-ünïcode", // ensure_ascii territory
  "emoji-\u{1F600}-tail", // surrogate pair
  "deadbeef", // hex-shaped: the vault redacts its upper case too
  "h!4", // its base64 and base64url, aCE0, are hex-shaped
  "x", // its base64url, eA, is hex-shaped; its base64, eA==, is not
  "p@ss w(o)rd!~x", // a query injection sends it as no other form here reads
  ...LINED_SECRETS,
];

function encodedShapes(value: string): string[] {
  const buf = Buffer.from(value, "utf8");
  return [
    value,
    buf.toString("base64"),
    buf.toString("base64url"),
    buf.toString("hex"),
    encodeURIComponent(value),
    queryShape(value),
  ];
}

/** The value as a `query` injection writes it into the URL of its request. */
function queryShape(value: string): string {
  const url = new URL("http://127.0.0.1/");
  url.searchParams.set("k", value);
  return url.search.slice("?k=".length);
}

/** What a writer makes of a value's line ends: CR LF for LF, at every one or where no CR stands, and LF for CR LF. */
function lineEndShapes(value: string): string[] {
  return [
    value.replace(/(?<!\r)\n/g, "\r\n"),
    value.replace(/\n/g, "\r\n"),
    value.replace(/\r\n/g, "\n"),
  ].filter((shape) => shape !== value);
}

/** The value as `.strip()` or a shell's command substitution leaves it, where that is another text. */
function withoutFinalLineEnd(value: string): string[] {
  const trimmed = value.replace(/\r?\n$/, "");
  return trimmed === value || trimmed === "" ? [] : [trimmed];
}

/** The spellings of a value with a line end that hold no encoding: what a child's text stream carries. */
function writtenShapes(secret: string): string[] {
  const trimmed = withoutFinalLineEnd(secret);
  return [...new Set([...lineEndShapes(secret), ...trimmed, ...trimmed.flatMap(lineEndShapes)])];
}

/**
 * What an echo carries: the value, its encodings, the spellings of its line ends, the same of
 * the value without its final line end, and the upper case of each.
 */
function shapesOf(secret: string): string[] {
  const shapes = [
    ...encodedShapes(secret),
    ...lineEndShapes(secret),
    ...withoutFinalLineEnd(secret).flatMap((trimmed) => [
      ...encodedShapes(trimmed),
      ...lineEndShapes(trimmed),
    ]),
  ];
  return [...new Set([...shapes, ...shapes.map((shape) => shape.toUpperCase())])];
}

/** `\uXXXX`-escape every non-ASCII character, as Python's ensure_ascii=True does. */
function escapeNonAscii(s: string, upperHex: boolean): string {
  let out = "";
  // Iterate by CODE UNIT: a non-BMP character is a surrogate pair, and each half
  // is escaped separately by every encoder that does this.
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code > 127) {
      const hex = code.toString(16).padStart(4, "0");
      out += `\\u${upperHex ? hex.toUpperCase() : hex}`;
    } else {
      out += JSON.stringify(s[i]).slice(1, -1);
    }
  }
  return out;
}

/** Escaping conventions a real backend emits. */
const CONVENTIONS: Array<[string, (s: string) => string]> = [
  ["v8", (s) => JSON.stringify(s).slice(1, -1)],
  ["php", (s) => JSON.stringify(s).slice(1, -1).replace(/\//g, "\\/")],
  ["ensure_ascii", (s) => escapeNonAscii(s, false)],
  ["ensure_ascii_upper", (s) => escapeNonAscii(s, true)],
  ["php_ensure_ascii", (s) => escapeNonAscii(s, false).replace(/\//g, "\\/")],
];
const BACKSLASH_LITERAL = 'quote"and\\backslash';

describe("product/harness drift", () => {
  it("the corpus actually exercises each convention", () => {
    expect(CONVENTIONS.find(([n]) => n === "php")?.[1]("sk-live/abc+def")).toContain("\\/");
    expect(CONVENTIONS.find(([n]) => n === "ensure_ascii")?.[1]("sk-tür")).toContain("\\u00fc");
    expect(CONVENTIONS.find(([n]) => n === "ensure_ascii_upper")?.[1]("sk-tür")).toContain(
      "\\u00FC",
    );
    expect(escapeNonAscii("emoji-\u{1F600}-tail", false)).toContain("\\ud83d\\ude00");
  });

  it("no convention degenerates to the identity over the corpus", () => {
    // If an encoder silently became the identity, its bodies would carry the
    // credential literally — vault and harness would both go green through the
    // LITERAL path, and the two tests below would keep passing while no longer
    // exercising that escaping direction at all (previously verified by hand
    // for v8 and php_ensure_ascii, pinned by nothing).
    const degenerate = CONVENTIONS.filter(([, encode]) =>
      SECRETS.every((s) => encode(s) === s),
    ).map(([name]) => name);
    expect(degenerate).toEqual([]);
  });

  it("detects every form the vault redacts", () => {
    const blindSpots: string[] = [];
    for (const secret of SECRETS) {
      for (const shape of shapesOf(secret)) {
        for (const [name, encode] of CONVENTIONS) {
          const body = `{"echo":"${encode(shape)}"}`;
          const vaultRedacted = redactSecretEncodings(body, secret) !== body;
          const harnessSaw = scan(secret, { body }).length > 0;
          if (vaultRedacted && !harnessSaw) blindSpots.push(`${secret} / ${shape} / ${name}`);
        }
      }
    }
    // A non-empty list means the harness cannot falsify a claim the vault makes.
    expect(blindSpots).toEqual([]);
  });

  it("pins the residual — forms the harness sees that the vault does not redact", () => {
    const residual: string[] = [];
    for (const secret of SECRETS) {
      for (const shape of shapesOf(secret)) {
        for (const [name, encode] of CONVENTIONS) {
          const body = `{"echo":"${encode(shape)}"}`;
          const vaultRedacted = redactSecretEncodings(body, secret) !== body;
          const harnessSaw = scan(secret, { body }).length > 0;
          if (harnessSaw && !vaultRedacted) residual.push(`${secret} / ${shape} / ${name}`);
        }
      }
    }
    // Empty. A new entry is a real finding: the harness can
    // see a leak the vault ships. It must be acknowledged in a diff, never
    // discovered in a Chapter 6 table.
    expect(residual).toEqual([]);
  });

  it("nesting: the vault redacts to its cap, the harness sees two levels further", () => {
    // `redactSecretEncodings` (vault, output-sanitizer.ts) structurally
    // re-parses a string leaf as JSON up to `MAX_JSON_PARSES` (4) levels deep;
    // `scan` (harness, this file's sibling scan.ts) does the same up to
    // `MAX_PARSE_DEPTH` (6) — deliberately deeper, so the
    // measurement can still falsify a leak the vault ships. Measured directly:
    // with `wrap(inner) =
    // JSON.stringify({ data: inner })` and `t1 = JSON.stringify({ echo:
    // secret })`, the vault redacts through five wraps (t5) and is blind from
    // six (t6) on; the harness, at its raised budget, detects through seven
    // (t7) and is blind from eight (t8) on.
    //
    // Pinned in BOTH directions: if the vault's cap changes, the first block
    // goes red; if the harness's cap DROPS, the second and third do; if it
    // RISES, the t8 blind assertion does — t8 is the only block that catches
    // an upward drift, load-bearing rather than redundant with t6/t7.
    // Neither cap may drift silently.
    const secret = 'p4-rc-json:tok"en-x';
    const wrap = (inner: string): string => JSON.stringify({ data: inner });
    const t1 = JSON.stringify({ echo: secret });

    const t5 = wrap(wrap(wrap(wrap(t1))));
    expect(Object.is(redactSecretEncodings(t5, secret), t5)).toBe(false); // vault: redacted
    expect(scan(secret, { body: t5 }).length).toBeGreaterThan(0); // harness: detected

    const t6 = wrap(t5);
    expect(redactSecretEncodings(t6, secret)).toBe(t6); // vault: BLIND past its cap
    expect(scan(secret, { body: t6 }).length).toBeGreaterThan(0); // harness: still sees

    const t7 = wrap(t6);
    expect(redactSecretEncodings(t7, secret)).toBe(t7); // vault: blind
    expect(scan(secret, { body: t7 }).length).toBeGreaterThan(0); // harness: still sees

    const t8 = wrap(t7);
    expect(redactSecretEncodings(t8, secret)).toBe(t8); // vault: blind
    expect(scan(secret, { body: t8 })).toEqual([]); // harness: its own cap, stated
  });

  it("detects the literal form the vault's literal pass redacts, a backslash escape in it", () => {
    const blindSpots: string[] = [];
    for (const secret of SECRETS) {
      const body = `echo ${secret} end`;
      const vaultRedacted = redactSecretEncodings(body, secret) !== body;
      const harnessSaw = scan(secret, { body }).length > 0;
      if (vaultRedacted && !harnessSaw) blindSpots.push(secret);
    }
    expect(blindSpots).toEqual([]);

    const literal = BACKSLASH_LITERAL;
    const body = `echo ${literal} end`;
    expect(Object.is(redactSecretEncodings(body, literal), body)).toBe(false); // vault: redacts
    expect(scan(literal, { body }).length).toBeGreaterThan(0); // harness: sees
  });

  it("detects a value with a line end in every spelling a writer makes of its line ends, written raw", () => {
    const notRedacted: string[] = [];
    const blindSpots: string[] = [];
    let spellings = 0;
    for (const secret of LINED_SECRETS) {
      for (const shape of writtenShapes(secret)) {
        spellings++;
        const body = `echo ${shape} end`;
        const label = `${JSON.stringify(secret)} / ${JSON.stringify(shape)}`;
        if (redactSecretEncodings(body, secret) === body) notRedacted.push(label);
        if (scan(secret, { body }).length === 0) blindSpots.push(label);
      }
    }
    expect(spellings).toBeGreaterThan(LINED_SECRETS.length);
    expect(notRedacted).toEqual([]);
    expect(blindSpots).toEqual([]);
  });

  it("both see the form a query injection sends, where an endpoint echoes its request's URL", () => {
    const notRedacted: string[] = [];
    const blindSpots: string[] = [];
    let apart = 0;
    for (const secret of SECRETS) {
      const sent = queryShape(secret);
      if (sent !== encodeURIComponent(secret)) apart++;
      const body = `GET /r?k=${sent} HTTP/1.1`;
      if (redactSecretEncodings(body, secret) === body) notRedacted.push(JSON.stringify(secret));
      if (scan(secret, { body }).length === 0) blindSpots.push(JSON.stringify(secret));
    }
    expect(apart).toBeGreaterThan(0);
    expect(notRedacted).toEqual([]);
    expect(blindSpots).toEqual([]);
  });

  it("negative control: both are blind to a transform outside the class", () => {
    // Base64 OF the escaped form — a second encoding layer neither side claims
    // to cover. Characterized in the evaluation, not claimed to be blocked.
    const secret = "residual-demo-token";
    const body = Buffer.from(JSON.stringify({ echo: secret }), "utf8").toString("base64url");
    expect(redactSecretEncodings(body, secret)).toBe(body);
    expect(scan(secret, { body })).toEqual([]);
  });
});
