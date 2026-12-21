import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { findPathPlaceholder } from "./placeholder.js";
import { swapCredential } from "./swap.js";
import type { SwapResult } from "./swap.js";

/** Telegram's bot token, `<digits>:<token>`: its `:` is what `encodeURIComponent` writes as `%3A`. */
const TELEGRAM_TOKEN = "123456:AA-bb_cc";
/** Every character a path segment takes as it stands. */
const PATH_CLASS = "AZaz09-._~!$&'()*+,;=:@";
/** A value `encodeURIComponent` leaves as it is. */
const UNENCODED_VALUE = "AZaz09-._~!'()*";
/** The text before the character a refused value holds. */
const PATH_VALUE = "tg-left";
const REFUSAL = "the secret value cannot be placed in a path segment";

const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, "utf8"));
const texts = (needles: Uint8Array[]): string[] =>
  needles.map((needle) => Buffer.from(needle).toString("utf8"));
const at = (path: string): URL => new URL(`https://192.0.2.10${path}`);

function swappedAt(path: string, value: Uint8Array | string): SwapResult {
  const url = at(path);
  const scan = findPathPlaceholder(url);
  if (scan.outcome !== "found") throw new Error(`expected one placeholder, got ${scan.outcome}`);
  return swapCredential(
    { headers: { accept: "*/*" }, url },
    scan.match.placement,
    typeof value === "string" ? bytes(value) : value,
  );
}

describe("swapCredential — a path placement writes the value into its segment as it stands", () => {
  it("Telegram's <digits>:<token> after the prefix bot, every other part of the target and every header as sent", () => {
    const result = swappedAt("/botharpoc:tg/getMe?offset=1", TELEGRAM_TOKEN);
    expect(result.url.href).toBe(`https://192.0.2.10/bot${TELEGRAM_TOKEN}/getMe?offset=1`);
    expect({ ...result.headers }).toEqual({ accept: "*/*" });
  });

  it("a whole-segment placement, no prefix", () => {
    expect(swappedAt("/harpoc:k/repos", TELEGRAM_TOKEN).url.pathname).toBe(
      `/${TELEGRAM_TOKEN}/repos`,
    );
  });

  it("every character of the class is written as it stands", () => {
    expect(swappedAt("/v1/botharpoc:k/x", PATH_CLASS).url.pathname).toBe(`/v1/bot${PATH_CLASS}/x`);
  });

  it("the other segments and the query are forwarded byte for byte", () => {
    const result = swappedAt("/a%20b/botharpoc:tg/c;d?x=1&y=%2F", TELEGRAM_TOKEN);
    expect(result.url.pathname).toBe(`/a%20b/bot${TELEGRAM_TOKEN}/c;d`);
    expect(result.url.search).toBe("?x=1&y=%2F");
  });

  it.each([
    [".", "bot", "/botharpoc:k/x", "/bot./x"],
    ["..", "x", "/xharpoc:k/y", "/x../y"],
    ["...", "", "/harpoc:k/y", "/.../y"],
  ])(
    "a value %j beside the prefix %j is taken: the segment is no dot segment",
    (value, _prefix, path, written) => {
      expect(swappedAt(path, value).url.pathname).toBe(written);
    },
  );
});

describe("swapCredential — a path placement's needles: the value and its encodeURIComponent form", () => {
  it("Telegram's token: the value and the form with %3A", () => {
    expect(texts(swappedAt("/botharpoc:tg/getMe", TELEGRAM_TOKEN).needles)).toEqual([
      TELEGRAM_TOKEN,
      "123456%3AAA-bb_cc",
    ]);
  });

  it("the whole class: the value and its encoded form", () => {
    expect(texts(swappedAt("/botharpoc:k", PATH_CLASS).needles)).toEqual([
      PATH_CLASS,
      encodeURIComponent(PATH_CLASS),
    ]);
  });

  it("a value encodeURIComponent leaves as it is: the value alone", () => {
    expect(texts(swappedAt("/botharpoc:k", UNENCODED_VALUE).needles)).toEqual([UNENCODED_VALUE]);
  });
});

describe("swapCredential — a path placement refuses a value that is not path-safe, in one fixed text", () => {
  it.each([
    "/",
    "?",
    "#",
    "%",
    " ",
    "\\",
    '"',
    "<",
    ">",
    "[",
    "]",
    "^",
    "`",
    "{",
    "|",
    "}",
    "é",
    "\t",
    "\r",
    "\n",
    "\0",
  ])("a value with %j", async (char) => {
    const err = await expectVaultError(
      () => swappedAt("/botharpoc:tg/getMe", `${PATH_VALUE}${char}right`),
      ErrorCode.INVALID_INJECTION_CONFIG,
    );
    expectAbsent(err.message, PATH_VALUE);
    expect(err.message).toBe(REFUSAL);
  });

  it("a value that is no UTF-8", async () => {
    const err = await expectVaultError(
      () => swappedAt("/botharpoc:tg/getMe", new Uint8Array([0x61, 0xff, 0x62])),
      ErrorCode.INVALID_INJECTION_CONFIG,
    );
    expect(err.message).toBe(REFUSAL);
  });

  it("an empty value", async () => {
    const err = await expectVaultError(
      () => swappedAt("/botharpoc:tg/getMe", ""),
      ErrorCode.INVALID_INJECTION_CONFIG,
    );
    expect(err.message).toBe(REFUSAL);
  });

  it.each([
    [".", "", "/harpoc:k/x"],
    ["..", "", "/harpoc:k/x"],
    [".", ".", "/.harpoc:k/x"],
  ])(
    "a value %j beside the prefix %j: the segment reads a dot segment",
    async (value, _prefix, path) => {
      const err = await expectVaultError(
        () => swappedAt(path, value),
        ErrorCode.INVALID_INJECTION_CONFIG,
      );
      expect(err.message).toBe(REFUSAL);
    },
  );

  it("a path that holds no placeholder of the placement's prefix", async () => {
    const err = await expectVaultError(
      () =>
        swapCredential(
          { headers: {}, url: at("/botharpoc:tg/getMe") },
          { type: "path", prefix: "x" },
          bytes(TELEGRAM_TOKEN),
        ),
      ErrorCode.INVALID_INJECTION_CONFIG,
    );
    expectAbsent(err.message, TELEGRAM_TOKEN);
    expect(err.message).toBe("the path carries no placeholder segment");
  });
});
