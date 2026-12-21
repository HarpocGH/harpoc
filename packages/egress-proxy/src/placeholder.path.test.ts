import type { IncomingHttpHeaders } from "node:http";
import { describe, expect, it } from "vitest";
import { proxyPathPrefixSchema } from "@harpoc/shared";
import { findPathPlaceholder, findPlaceholder, pathSegmentMatch } from "./placeholder.js";
import { parseTarget } from "./upstream.js";

const at = (path: string): URL => new URL(`https://192.0.2.10${path}`);
const PREFIX_32 = "a".repeat(32);
const PREFIX_33 = "a".repeat(33);
/** Every printable ASCII character alone, a letter outside ASCII, and the lengths around the bound. */
const PREFIX_CANDIDATES = [
  ...Array.from({ length: 0x7f - 0x20 }, (_, index) => String.fromCharCode(0x20 + index)),
  "é",
  "",
  "bot",
  "aZ09._~-",
  PREFIX_32,
  PREFIX_33,
];

describe("findPathPlaceholder — a segment that reads <prefix>harpoc:<name> to its end", () => {
  it.each<[string, string, string, string]>([
    ["a prefix (Telegram's /bot<token>/…)", "/botharpoc:tg/getMe", "bot", "tg"],
    ["none: the whole segment", "/harpoc:k/repos", "", "k"],
    ["the last segment", "/v1/user/harpoc:gh-pat", "", "gh-pat"],
    ["32 characters before it", `/${PREFIX_32}harpoc:k/x`, PREFIX_32, "k"],
    ["every character of the prefix's class", "/aZ09._~-harpoc:k/x", "aZ09._~-", "k"],
    ["a dot as the prefix", "/.harpoc:k", ".", "k"],
    ["__proto__ as the name", "/harpoc:__proto__", "", "__proto__"],
  ])("%s: %s", (_label, path, prefix, name) => {
    expect(findPathPlaceholder(at(path))).toStrictEqual({
      outcome: "found",
      match: {
        placeholder: { name, handle: `secret://${name}`, raw: `harpoc:${name}` },
        placement: { type: "path", prefix },
      },
    });
  });

  it.each([
    ["33 characters before it", `/${PREFIX_33}harpoc:k/x`],
    ["the project form, which holds slashes", "/harpoc://p/k"],
    ["the project form inside the path", "/harpoc://p/k/x"],
    ["an encoded colon, never decoded", "/botharpoc%3Ak/getMe"],
    ["a placeholder mid-segment", "/botharpoc:k.json/x"],
    ["a character outside the prefix's class before it", "/bot!harpoc:k/x"],
    ["another case", "/botHarpoc:k/x"],
    ["no name", "/botharpoc:/x"],
    ["the query, which is no path", "/x?p=harpoc:k"],
  ])("not a position: %s", (_label, path) => {
    expect(findPathPlaceholder(at(path))).toEqual({ outcome: "none" });
  });

  it("a prefix is found exactly where proxyPathPrefixSchema, by which the engine judges the target's pathPrefix, takes it", () => {
    const disagreeing = PREFIX_CANDIDATES.filter((prefix) => {
      const placement = pathSegmentMatch(`${prefix}harpoc:k`)?.placement;
      const found = placement?.type === "path" && placement.prefix === prefix;
      return found !== proxyPathPrefixSchema.safeParse(prefix).success;
    });
    expect(disagreeing).toEqual([]);
  });

  it.each([
    ["two segments", "/botharpoc:a/harpoc:b"],
    ["one placeholder twice", "/harpoc:k/x/harpoc:k"],
  ])("%s → multiple", (_label, path) => {
    expect(findPathPlaceholder(at(path))).toEqual({ outcome: "multiple" });
  });

  it.each([
    ["the base-URL form, past its host segment", "/192.0.2.10/botharpoc:tg/getMe"],
    ["the absolute form", "http://192.0.2.10/botharpoc:tg/getMe"],
    ["a dot segment the parser resolved", "/192.0.2.10/x/../botharpoc:tg/getMe"],
  ])("read on the path as parseTarget holds it: %s", (_label, line) => {
    const parsed = parseTarget(line);
    if (!parsed.ok) throw new Error(`the line did not parse: ${line}`);
    expect(parsed.target.url.pathname).toBe("/botharpoc:tg/getMe");
    expect(findPathPlaceholder(parsed.target.url)).toEqual({
      outcome: "found",
      match: {
        placeholder: { name: "tg", handle: "secret://tg", raw: "harpoc:tg" },
        placement: { type: "path", prefix: "bot" },
      },
    });
  });
});

describe("findPlaceholder counts the path position among the others", () => {
  it("a path position alone is the request's one placeholder", () => {
    expect(findPlaceholder({ accept: "*/*" }, at("/botharpoc:tg/getMe?offset=1"))).toEqual({
      outcome: "found",
      match: {
        placeholder: { name: "tg", handle: "secret://tg", raw: "harpoc:tg" },
        placement: { type: "path", prefix: "bot" },
      },
    });
  });

  it.each<[string, IncomingHttpHeaders, string]>([
    ["beside a header", { "x-api-key": "harpoc:a" }, "/botharpoc:b/getMe"],
    ["beside a Bearer naming the same secret", { authorization: "Bearer harpoc:a" }, "/harpoc:a/x"],
    ["beside a query parameter", {}, "/botharpoc:a/getMe?token=harpoc:b"],
    ["two segments and nothing else", {}, "/harpoc:a/harpoc:b"],
  ])("%s → multiple, before any resolution", (_label, headers, path) => {
    expect(findPlaceholder(headers, at(path))).toEqual({ outcome: "multiple" });
  });
});
