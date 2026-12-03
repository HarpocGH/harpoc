import { describe, expect, it } from "vitest";

import { renderVaultText, vaultText } from "./error-text.js";
import type { TextPart } from "./error-text.js";
import { ERRNO_CODES, errnoOf, errnoToken, failureText } from "./errno-words.js";
import { VaultError } from "./errors.js";

const MARKER = "zq-foreign-text-marker";

const rendered = (part: TextPart): string => renderVaultText(vaultText`${part}`);

const throwingGetter = (name: string): object =>
  Object.defineProperty({}, name, {
    get() {
      throw new Error(MARKER);
    },
  });

describe("errno-words", () => {
  it("a listed errno code is its token", () => {
    expect(ERRNO_CODES.includes("ENOENT")).toBe(true);
    expect(rendered(errnoToken("ENOENT"))).toBe("ENOENT");
  });

  it("a code off the list, in the wrong case or no string is the unknown word", () => {
    expect([errnoToken("enoent"), errnoToken(42), errnoToken(undefined)].map(rendered)).toEqual([
      "unknown error",
      "unknown error",
      "unknown error",
    ]);
    expect(rendered(errnoToken(MARKER, "no code"))).toBe("no code");
  });

  it("errnoOf reads a listed code and never throws", () => {
    expect(errnoOf(Object.assign(new Error(MARKER), { code: "ENOENT" }))).toBe("ENOENT");
    expect(errnoOf(Object.assign(new Error(MARKER), { code: "enoent" }))).toBeUndefined();
    expect(errnoOf(Object.assign(new Error(MARKER), { code: 13 }))).toBeUndefined();
    expect(errnoOf(throwingGetter("code"))).toBeUndefined();
    expect(errnoOf(MARKER)).toBeUndefined();
    expect(errnoOf(undefined)).toBeUndefined();
    expect(errnoOf(null)).toBeUndefined();
  });

  it("failureText gives a VaultError's message", () => {
    const err = VaultError.vaultLocked();
    expect(failureText(err, "x")).toBe(err.message);
  });

  it("failureText gives the words with the listed code of an error that is no VaultError, never its message", () => {
    const text = failureText(
      Object.assign(new Error(MARKER), { code: "EACCES" }),
      "the start failed unexpectedly",
    );
    expect(text.includes(MARKER)).toBe(false);
    expect(text).toBe("the start failed unexpectedly (EACCES)");
  });

  it("failureText gives the words alone for a thrown value without a listed code", () => {
    const vaultErrorUnread = Object.defineProperty(VaultError.vaultLocked(), "message", {
      get() {
        throw new Error(MARKER);
      },
    });
    const texts = [
      new Error(MARKER),
      MARKER,
      undefined,
      throwingGetter("message"),
      vaultErrorUnread,
    ].map((thrown) => failureText(thrown, "the command failed unexpectedly"));
    expect(texts.some((text) => text.includes(MARKER))).toBe(false);
    expect(texts).toEqual(Array(5).fill("the command failed unexpectedly"));
  });
});
