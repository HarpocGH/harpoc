import { describe, expect, it } from "vitest";

import {
  NEVER_KEPT_RESPONSE_HEADERS,
  isNeverKeptResponseHeader,
  keepsResponseHeader,
  keptEntryNamesOnlyNeverKept,
  pickKeptResponseHeaders,
} from "./kept-headers.js";
import { keptResponseHeadersSchema } from "./schemas.js";

const SEVEN_NAMES = [
  "set-cookie",
  "set-cookie2",
  "authorization",
  "www-authenticate",
  "authentication-info",
  "location",
  "content-location",
];

describe("the kept response headers' matcher", () => {
  it("keeps the name of an exact entry in another case, and no longer name", () => {
    expect(keepsResponseHeader(["x-request-id"], "X-Request-ID")).toBe(true);
    expect(keepsResponseHeader(["X-Request-Id"], "x-request-id")).toBe(true);
    expect(keepsResponseHeader(["x-request-id"], "x-request-id-2")).toBe(false);
  });

  it("keeps every name a * entry begins, in any case, and no name it does not begin", () => {
    expect(keepsResponseHeader(["x-ratelimit-*"], "X-RateLimit-Remaining")).toBe(true);
    expect(keepsResponseHeader(["X-RateLimit-*"], "x-ratelimit-reset")).toBe(true);
    expect(keepsResponseHeader(["x-ratelimit-*"], "x-rate")).toBe(false);
  });

  it("refuses a bare * in the schema", () => {
    expect(keptResponseHeadersSchema.safeParse(["*"]).success).toBe(false);
  });

  it("lists the seven names no entry keeps", () => {
    expect(NEVER_KEPT_RESPONSE_HEADERS).toEqual(SEVEN_NAMES);
  });

  const neverKept: ReadonlyArray<readonly [string, string]> = [
    ...SEVEN_NAMES.map((name): readonly [string, string] => [name, `${name.slice(0, 3)}*`]),
    ["proxy-authenticate", "proxy-*"],
    ["Proxy-Authorization", "PROXY-*"],
    ["proxy-status", "pro*"],
  ];

  it.each(neverKept)("never keeps %s, under an exact entry or under %s", (name, starEntry) => {
    expect(isNeverKeptResponseHeader(name)).toBe(true);
    expect(isNeverKeptResponseHeader(name.toUpperCase())).toBe(true);
    expect(keepsResponseHeader([name], name)).toBe(false);
    expect(keepsResponseHeader([starEntry], name.toUpperCase())).toBe(false);
    expect(pickKeptResponseHeaders([name, starEntry], { [name]: "v" })).toEqual({});
    expect(keptEntryNamesOnlyNeverKept(name)).toBe(true);
    expect(keptEntryNamesOnlyNeverKept(name.toUpperCase())).toBe(true);
    expect(keptEntryNamesOnlyNeverKept(starEntry)).toBe(starEntry.toLowerCase() === "proxy-*");
  });

  it.each(["x-request-id", "location*", "set-cookie*", "__proto__*"])(
    "does not take %s for an entry that names only headers never kept",
    (entry) => {
      expect(keptEntryNamesOnlyNeverKept(entry)).toBe(false);
    },
  );

  it("never keeps __proto__ under an exact entry", () => {
    expect(keepsResponseHeader(["__proto__"], "__proto__")).toBe(false);
  });

  it("never keeps __PROTO__ under _*, in the matcher and in the pick", () => {
    expect(keepsResponseHeader(["_*"], "__PROTO__")).toBe(false);
    expect(pickKeptResponseHeaders(["_*"], { __PROTO__: "p", _a: "a" })).toEqual({ _a: "a" });
    expect(isNeverKeptResponseHeader("__PROTO__")).toBe(true);
  });

  it("keeps a name Object.prototype holds, its value never joined to the prototype's", () => {
    expect(pickKeptResponseHeaders(["constructor"], { constructor: "a" })).toEqual({
      constructor: "a",
    });
  });

  it("never keeps __proto__ under _*, and keeps the other name _* begins", () => {
    expect(keepsResponseHeader(["_*"], "__proto__")).toBe(false);
    expect(keptEntryNamesOnlyNeverKept("__proto__")).toBe(true);
    expect(keptEntryNamesOnlyNeverKept("_*")).toBe(false);
    const headers = JSON.parse('{"__proto__":"p","_a":"a"}') as Record<string, string>;
    const kept = pickKeptResponseHeaders(["_*"], headers);
    expect(kept).toEqual({ _a: "a" });
    expect(Object.hasOwn(kept, "__proto__")).toBe(false);
    expect(Object.getPrototypeOf(kept)).toBe(Object.prototype);
  });

  it("joins two lines of one name with a comma and a space, the name in lower case", () => {
    expect(
      pickKeptResponseHeaders(["X-RateLimit-*", "x-trace"], {
        "x-ratelimit-remaining": ["5", "4"],
        "x-ratelimit-reset": undefined,
        "X-Trace": "a",
        "x-trace": "b",
        "content-type": "text/plain",
      }),
    ).toEqual({ "x-ratelimit-remaining": "5, 4", "x-trace": "a, b" });
  });
});
