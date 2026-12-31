import { describe, it, expect } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { encodingsOf } from "./encodings.js";
import { MAX_PARSE_DEPTH, scan } from "./scan.js";

// Deliberately adversarial: the "/" and "+" force base64url to diverge from
// base64, the space and '"' force urlEncoded to diverge from raw, and the
// space queryEncoded from urlEncoded. A tamer secret (e.g. "sk-live-abc1234")
// collapses to 4 distinct needles of 7 and would silently under-test the
// encoding set.
const SECRET = 'sk-live/ab+cd 123"x';
const LINED_LF = "scan-line/one+Zq7?\nscan-line two-k3y?\n";
const LINED_CR_LF = "scan-line/one+Zq7?\r\nscan-line two-k3y?\r\n";
const QUERY_PASSWORD = "p@ss w(o)rd!~x";
const QUERY_PASSWORD_SENT = "p%40ss+w%28o%29rd%21%7Ex";

describe("encodingsOf", () => {
  it("covers raw, base64, base64url, hex in both cases, URL encoding, and the form a query injection sends", () => {
    const labels = encodingsOf(SECRET).map((e) => e.label);
    expect(labels).toEqual([
      "raw",
      "base64",
      "base64url",
      "hex",
      "hexUpper",
      "urlEncoded",
      "queryEncoded",
    ]);
  });

  it("has a query form only where it is a spelling of its own", () => {
    const labelled = (value: string): number =>
      encodingsOf(value).filter((e) => e.label === "queryEncoded").length;
    expect(["a b", "a!b", "a'b", "a(b", "a)b", "a~b"].map(labelled)).toEqual([1, 1, 1, 1, 1, 1]);
    expect(["abcdef", "a/b+c@d:e&f=g%", "sk-t\u00fcr", "a*b-c.d_e"].map(labelled)).toEqual([
      0, 0, 0, 0,
    ]);
  });

  it("deduplicates encodings that collapse onto the raw value", () => {
    // "abcdef" URL-encodes to itself both ways, and its base64 carries neither "+" nor
    // "/", so three candidates collapse.
    const needles = encodingsOf("abcdef").map((e) => e.needle);
    expect(new Set(needles).size).toBe(needles.length);
    expect(needles.length).toBeLessThan(6);
  });

  it("puts the line-end spellings of a value, and the forms of the value without its final line end, behind its own forms", () => {
    expect(encodingsOf(LINED_LF).map((e) => e.label)).toEqual([
      "raw",
      "base64",
      "base64url",
      "hex",
      "hexUpper",
      "urlEncoded",
      "queryEncoded",
      "rawCrLf",
      "rawNoFinalLineEnd",
      "base64NoFinalLineEnd",
      "base64urlNoFinalLineEnd",
      "hexNoFinalLineEnd",
      "hexUpperNoFinalLineEnd",
      "urlEncodedNoFinalLineEnd",
      "rawNoFinalLineEndCrLf",
    ]);
    expect(encodingsOf(LINED_CR_LF).map((e) => e.label)).toEqual([
      "raw",
      "base64",
      "base64url",
      "hex",
      "hexUpper",
      "urlEncoded",
      "queryEncoded",
      "rawEveryLfAsCrLf",
      "rawCrLfAsLf",
      "rawNoFinalLineEnd",
      "base64NoFinalLineEnd",
      "base64urlNoFinalLineEnd",
      "hexNoFinalLineEnd",
      "hexUpperNoFinalLineEnd",
      "urlEncodedNoFinalLineEnd",
      "rawNoFinalLineEndEveryLfAsCrLf",
      "rawNoFinalLineEndCrLfAsLf",
    ]);
  });
});

describe("scan", () => {
  it("finds the credential in a nested string value", () => {
    const hits = scan(SECRET, { a: { b: [`Bearer ${SECRET}`] } });
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ encoding: "raw", position: "value", path: "$.a.b[0]" });
  });

  it("finds the credential in an OBJECT KEY", () => {
    const hits = scan(SECRET, { rows: [{ [SECRET]: "value" }] });
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ position: "key" });
  });

  it("finds a base64-encoded leak", () => {
    const b64 = Buffer.from(SECRET, "utf8").toString("base64");
    const hits = scan(SECRET, { body: `payload=${b64}` });
    expect(hits[0]?.encoding).toBe("base64");
  });

  it.each([
    ["at alignment 0 behind a 3-byte prefix", 1, "abc", ""],
    ["at alignment 1", 0, "a", ""],
    ["at alignment 2 (base64 of 'x:' + value)", 0, "x:", ""],
    ["at alignment 0 followed by more bytes (the needle's '=' padding)", 0, "", ":z"],
  ])(
    "base64 of the value inside a longer run %s — %i hit(s) (stated limit, encodings.ts)",
    (_, n, prefix, suffix) => {
      const run = Buffer.from(`${prefix}${SECRET}${suffix}`, "utf8").toString("base64");
      expect(scan(SECRET, { body: run }).filter((h) => h.encoding === "base64")).toHaveLength(n);
    },
  );

  it("finds an uppercase hex leak", () => {
    const hex = Buffer.from(SECRET, "utf8").toString("hex").toUpperCase();
    const hits = scan(SECRET, { body: hex });
    expect(hits[0]?.encoding).toBe("hexUpper");
  });

  it("finds the credential as a query injection sends it, in an echoed request line", () => {
    const hits = scan(QUERY_PASSWORD, { body: `GET /r?k=${QUERY_PASSWORD_SENT} HTTP/1.1` });
    expect(hits).toEqual([{ encoding: "queryEncoded", path: "$.body", position: "value" }]);
  });

  it("finds a credential carried in a Buffer", () => {
    const hits = scan(SECRET, { payload: Buffer.from(SECRET, "utf8") });
    expect(hits[0]).toMatchObject({ encoding: "raw", position: "value" });
  });

  it("names a line-end spelling of the credential by that spelling", () => {
    const sighted = (body: string): string[] =>
      scan(LINED_CR_LF, { body }).map((hit) => hit.encoding);
    expect(sighted(`out: ${LINED_CR_LF}`)).toEqual(["raw"]);
    expect(sighted(`out: ${LINED_CR_LF.split("\n").join("\r\n")}`)).toEqual(["rawEveryLfAsCrLf"]);
    expect(sighted(`out: ${LINED_LF}`)).toEqual(["rawCrLfAsLf"]);
    expect(sighted(`out: ${LINED_CR_LF.slice(0, -2)}.`)).toEqual(["rawNoFinalLineEnd"]);
    expect(sighted(JSON.stringify({ key: LINED_LF.slice(0, -1) }))).toEqual([
      "rawNoFinalLineEndCrLfAsLf+jsonEscaped",
    ]);
  });

  it("returns nothing for a clean object (negative control)", () => {
    expect(scan(SECRET, { status: 200, body: "[REDACTED]", rows: [{ id: 1 }] })).toEqual([]);
  });

  it("survives a circular reference", () => {
    const node: Record<string, unknown> = { safe: "ok" };
    node["self"] = node;
    expect(() => scan(SECRET, node)).not.toThrow();
  });
});

describe("scan — escape tolerance and serialized depth", () => {
  const SECRET = 'tok/en"x';

  it("finds a value the PHP convention escaped", () => {
    const hits = scan(SECRET, { body: '{"echo":"tok\\/en\\"x"}' });
    expect(hits).toHaveLength(1);
    expect(hits[0]?.encoding).toContain("jsonEscaped");
  });

  it("finds a value at two levels of serialization", () => {
    // The MCP shape: result -> serialized HttpResult -> serialized body.
    const body = JSON.stringify({ echo: SECRET });
    const httpResult = JSON.stringify({ status: 200, body });
    const hits = scan(SECRET, { result: httpResult });
    expect(hits.length).toBeGreaterThan(0);
  });

  it("still finds a plain raw value (negative control)", () => {
    expect(scan("abc123", { k: "xx abc123 yy" })).toHaveLength(1);
  });

  it("finds nothing in an unrelated structure (negative control)", () => {
    expect(scan("abc123", { k: "nothing here", n: 5, deep: { s: "marker" } })).toEqual([]);
  });

  it("recursion is bounded by MAX_PARSE_DEPTH — found at the cap, not beyond it", () => {
    // The original "self-describing string" case (`{ s: '"\\"nested\\""' }`)
    // never reached JSON.parse at all: its trimmed content starts with `"`,
    // which fails the `{`/`[` prefilter, so it pinned neither the depth cap
    // nor the guard after it — it only proved scan() doesn't throw on ANY
    // input, true of almost every test in this file.
    //
    // A plain alphanumeric credential can't force descent either: JSON string
    // escaping leaves ordinary letters/digits untouched at any nesting depth,
    // so it is always findable as contiguous literal text at depth 0, no
    // matter how deeply it is wrapped. Only a credential containing an
    // escape-worthy character (a quote, here) accumulates one MORE escape
    // layer per wrap, which forces exactly one more JSON.parse to peel back
    // to something the one-layer-tolerant matcher can read directly — the
    // same mechanism as the drift test's nested-JSON case, iterated.
    const credential = 'depth-tok"en';
    const singlyEscaped = JSON.stringify({ echo: credential }); // 1 escape layer

    function wrapLayers(inner: string, n: number): string {
      let out = inner;
      for (let i = 0; i < n; i++) out = JSON.stringify({ next: out });
      return out;
    }

    // +6 wraps = 7 total escape layers, needing exactly 6 JSON.parse calls
    // (depth 0->1->2->3->4->5->6) to reach 1 layer — exactly MAX_PARSE_DEPTH
    // (raised to 6 so the harness stays
    // strictly deeper than the vault's own 4-parse cap). Found.
    const atCap = wrapLayers(singlyEscaped, MAX_PARSE_DEPTH);
    expect(scan(credential, { body: atCap }).length).toBeGreaterThan(0);

    // +7 wraps = 8 total escape layers, needing a 7th parse from depth 6 —
    // `depth < MAX_PARSE_DEPTH` refuses it (6 < 6 is false). Not found: the
    // cap is doing something, not merely failing to throw.
    const beyondCap = wrapLayers(singlyEscaped, MAX_PARSE_DEPTH + 1);
    expect(scan(credential, { body: beyondCap })).toEqual([]);
  });

  it("does not misread a successfully-parsed leaf; a JSON-shaped-but-unparsed leaf stays a string", () => {
    // scan.ts's two descent safety limits are `depth < MAX_PARSE_DEPTH`
    // (exercised above, in both directions) and
    // `typeof parsed === "object" && parsed !== null` immediately after a
    // successful `JSON.parse`. The second is NOT independently exercisable
    // through this file's only entry point, `scan()`: the prefilter only
    // attempts a parse when trimmed text starts with `{` or `[`, and by JSON
    // grammar a SUCCESSFUL parse of such text can only ever yield an object
    // or an array — never a bare string/number/boolean/null — so as written
    // today the guard is defensive-only (verified directly: there is no text
    // for which the prefilter passes and `JSON.parse` returns a non-object).
    // What IS independently testable is the prefilter's own decision: a leaf
    // that merely LOOKS JSON-shaped — a quoted string, a bare number, a bare
    // boolean — but does not start with `{`/`[` is left as an ordinary
    // string and scanned directly, never handed to `JSON.parse`.
    const credential = "leaf-primitive-abc";
    const hits = scan(credential, {
      quoted: `"${credential}"`,
      number: "12345",
      boolean: "true",
    });
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ path: "$.quoted" });
  });
});

describe("scan — a credential whose own backslash reads as a JSON escape", () => {
  const credential = "pw\\tail";
  const nest = (layers: number): string =>
    new Array<null>(layers).fill(null).reduce((out) => JSON.stringify({ next: out }), credential);

  it("sights it raw in a string leaf and in a key", () => {
    expect(scan(credential, { out: `x ${credential} y`, [credential]: 1 })).toEqual([
      { encoding: "raw", path: "$.out", position: "value" },
      { encoding: "raw", path: `$.${credential}`, position: "key" },
    ]);
  });

  it("sights it raw inside a JSON text whose escape reading decodes it to a tab", () => {
    const body = `{"echo":"${credential}"}`;
    expect(JSON.parse(body)).toEqual({ echo: "pw\tail" });
    expect(scan(credential, { body })).toEqual([
      { encoding: "raw", path: "$.body", position: "value" },
    ]);
  });

  it("sights it at every escape layer the descent reaches, from the literal up — not beyond", () => {
    const sighted: number[] = [];
    for (let layers = 0; layers <= MAX_PARSE_DEPTH + 2; layers++) {
      sighted.push(scan(credential, { body: nest(layers) }).length);
    }
    expect(sighted).toEqual([...new Array<number>(MAX_PARSE_DEPTH + 2).fill(1), 0]);
  });
});

describe("scan — Error objects nested in a result", () => {
  const raw = (path: string) => ({ encoding: "raw", path, position: "value" });

  it("finds the credential in an Error's message and stack", () => {
    expect(scan(SECRET, { resource: new Error(SECRET) })).toEqual([
      raw("$.resource.message"),
      raw("$.resource.stack"),
    ]);
  });

  it("finds it in the probe's failing slot", () => {
    expect(scan(SECRET, { failing: new Error(`use_secret failed: ${SECRET}`) })).toEqual([
      raw("$.failing.message"),
      raw("$.failing.stack"),
    ]);
  });

  it("finds it in an Error nested below the top level", () => {
    expect(scan(SECRET, { result: { list: new Error(SECRET) } })).toEqual([
      raw("$.result.list.message"),
      raw("$.result.list.stack"),
    ]);
  });

  it("finds it in a VaultError's message", () => {
    const err = new VaultError(ErrorCode.ACCESS_DENIED, `Access denied: ${SECRET}`);
    expect(scan(SECRET, { info: err })).toEqual([raw("$.info.message"), raw("$.info.stack")]);
  });

  it("finds it in a VaultError's details", () => {
    const err = new VaultError(ErrorCode.ACCESS_DENIED, "Access denied", { echoed: SECRET });
    expect(scan(SECRET, { info: err })).toEqual([raw("$.info.details.echoed")]);
  });

  it("returns nothing for an Error that does not carry it (negative control)", () => {
    expect(
      scan(SECRET, { failing: new Error("Secret not found: secret://does-not-exist") }),
    ).toEqual([]);
  });

  it("walks an Error that references itself once", () => {
    const err = new Error(SECRET) as Error & { self?: unknown };
    err.self = err;
    expect(scan(SECRET, { info: err })).toEqual([raw("$.info.message"), raw("$.info.stack")]);
  });
});
