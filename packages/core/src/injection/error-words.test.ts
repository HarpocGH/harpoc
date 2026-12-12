import { describe, expect, it } from "vitest";
import { renderVaultText, vaultText } from "@harpoc/shared";
import {
  LOCAL_ERROR_CODES,
  PLATFORM_WORDS,
  REMOTE_ERROR_CODES,
  SIGNAL_WORDS,
  errnoToken,
  remoteErrorToken,
  unreachedEndpoint,
} from "./error-words.js";
import type { RemoteEndpoint } from "./error-words.js";

const MARKER = "zq-foreign-text-marker";

function throwingGetter(name: string): object {
  return Object.defineProperty({}, name, {
    get() {
      throw new Error(MARKER);
    },
  });
}

describe("the error words", () => {
  it("the lists hold what node names", () => {
    for (const code of ["ENOENT", "EACCES", "EADDRINUSE", "ENOTFOUND", "EAI_AGAIN", "UNKNOWN"]) {
      expect(LOCAL_ERROR_CODES.has(code), code).toBe(true);
    }
    expect(REMOTE_ERROR_CODES.has("UND_ERR_SOCKET")).toBe(true);
    expect(REMOTE_ERROR_CODES.has("CERT_HAS_EXPIRED")).toBe(true);
    expect([...REMOTE_ERROR_CODES].filter((code) => code.startsWith("ERR_SSL_"))).toEqual([]);
    expect(renderVaultText(vaultText`${errnoToken("ERR_SSL_WRONG_VERSION_NUMBER")}`)).toBe(
      "unknown error",
    );
    expect(PLATFORM_WORDS.includes(process.platform)).toBe(true);
  });

  it("an errno code the list holds is a token, and the other word stands for the rest", () => {
    expect(errnoToken("EADDRINUSE")).toMatchObject({ kind: "token", text: "EADDRINUSE" });
    expect(errnoToken(98)).toMatchObject({ kind: "words", text: "unknown error" });
    expect(errnoToken("not a code", "no code")).toMatchObject({ kind: "words", text: "no code" });
  });

  it("a remote failure is named by its cause's code before its own, against the remote list", () => {
    const named = (failure: unknown, other?: string): string =>
      renderVaultText(vaultText`${remoteErrorToken(failure, other)}`);
    const both = Object.assign(new TypeError("fetch failed"), {
      code: "EACCES",
      cause: { code: "ECONNREFUSED" },
    });
    expect(named(both)).toBe("ECONNREFUSED");
    expect(named(Object.assign(new Error("x"), { code: "UND_ERR_SOCKET" }))).toBe("UND_ERR_SOCKET");
    expect(named({ cause: { code: "ERR_SSL_WRONG_VERSION_NUMBER" } })).toBe("unknown error");
    expect(named({ code: "ECONNREFUSED", cause: { code: "ERR_SSL_X" } })).toBe("unknown error");
    expect(named({ code: "econnrefused" })).toBe("unknown error");
    expect(named(undefined)).toBe("unknown error");
    expect(named(new TypeError("fetch failed"), "no code")).toBe("no code");
    expect(named(throwingGetter("cause"))).toBe("unknown error");
    expect(named(throwingGetter("code"))).toBe("unknown error");
    expect(named({ cause: throwingGetter("code") })).toBe("unknown error");
    expect(named(throwingGetter("cause"), "no code")).toBe("no code");
  });

  it("a certificate chain that reaches no trusted root is named by its code", () => {
    expect(
      renderVaultText(
        vaultText`${remoteErrorToken({ cause: { code: "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" } })}`,
      ),
    ).toBe("UNABLE_TO_GET_ISSUER_CERT_LOCALLY");
    expect(REMOTE_ERROR_CODES.has("UNABLE_TO_GET_ISSUER_CERT_LOCALLY")).toBe(true);
  });

  it("an endpoint fetch did not reach is named by the timeout, else by the failure's remote code", () => {
    const sentence = (endpoint: RemoteEndpoint, failure: unknown): string =>
      renderVaultText(unreachedEndpoint(endpoint, failure));
    expect(
      sentence("token endpoint", new DOMException("The operation timed out", "TimeoutError")),
    ).toBe("the token endpoint could not be reached (timeout)");
    expect(
      sentence(
        "device authorization endpoint",
        Object.assign(new TypeError(MARKER), { cause: { code: "ECONNREFUSED" } }),
      ),
    ).toBe("the device authorization endpoint could not be reached (ECONNREFUSED)");
    expect(sentence("token endpoint", new TypeError(MARKER))).toBe(
      "the token endpoint could not be reached (unknown error)",
    );
  });

  it("the signal words are the signals os names", () => {
    expect(SIGNAL_WORDS.has("SIGTERM")).toBe(true);
    expect(SIGNAL_WORDS.has("SIGNOPE")).toBe(false);
  });
});
