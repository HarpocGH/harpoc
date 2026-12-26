import { describe, it, expect } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import type { ProxyReported, ProxyServed } from "@harpoc/egress-proxy";
import { ESCAPED_CLASS } from "../__fixtures__/escaped-class.js";
import { handshakeFailedLine, refusalLine, servedLine } from "./server.js";

/** Text a client could send: ESC, a line feed, U+202E (right-to-left override), U+2028 (line separator). */
const FOREIGN = "a\u001b[2Kb\nc\u202ed\u2028e";
/** FOREIGN as the journal prints it: one line, each of the four as its escape. */
const FOREIGN_SHOWN = "a\\x1b[2Kb\\nc\\u202ed\\u2028e";
/** A backslash and a letter of another script, which the one-line escape leaves as they are. */
const KEPT = "C:\\x\u0430";

describe("the egress proxy's refusal line", () => {
  it("prints an operation, a principal and a handle that hold a control character, U+202E and U+2028 escaped, on one line", () => {
    const reported: ProxyReported = {
      operation: `CONNECT ${FOREIGN}:443`,
      principal: FOREIGN,
      tokenless: true,
      trustedBy: "socket",
      handle: `secret://${FOREIGN}`,
    };

    const line = refusalLine(ErrorCode.ACCESS_DENIED, reported, true);

    expect(ESCAPED_CLASS.test(line)).toBe(false);
    expect(line).toBe(
      `[harpoc] egress proxy: ACCESS_DENIED CONNECT ${FOREIGN_SHOWN}:443 principal=${FOREIGN_SHOWN} secret=secret://${FOREIGN_SHOWN} tokenless=socket`,
    );
  });

  it.each<[string, ErrorCode, ProxyReported | undefined, boolean, string]>([
    ["a code alone", ErrorCode.URL_NOT_ALLOWED, undefined, false, "URL_NOT_ALLOWED"],
    [
      "a denied CONNECT",
      ErrorCode.PROXY_CONNECT_DENIED,
      {
        operation: "CONNECT evil.example:443",
        principal: "agent1",
        tokenless: false,
        reason: "ca",
      },
      false,
      "PROXY_CONNECT_DENIED CONNECT evil.example:443 principal=agent1 reason=ca",
    ],
    [
      "a brokered request's refusal under --proxy-log",
      ErrorCode.ACCESS_DENIED,
      {
        operation: "GET https://api.example.com:8443",
        principal: "a",
        tokenless: true,
        handle: "secret://team/k",
      },
      true,
      "ACCESS_DENIED GET https://api.example.com:8443 principal=a secret=secret://team/k tokenless",
    ],
    [
      "an own request's check, without a token on its trusted socket",
      ErrorCode.ACCESS_DENIED,
      { operation: "proxy check", principal: "agent1", tokenless: true, trustedBy: "socket" },
      false,
      "ACCESS_DENIED proxy check principal=agent1 tokenless=socket",
    ],
    [
      "an own request's read at its bucket, a principal that is no agent name",
      ErrorCode.RATE_LIMIT_EXCEEDED,
      { operation: "proxy response-headers", principal: null, tokenless: false, limit: "secret" },
      false,
      "RATE_LIMIT_EXCEEDED proxy response-headers principal=- limit=secret",
    ],
    [
      "a 407 of the uid rule",
      ErrorCode.INVALID_TOKEN,
      { operation: "CONNECT [::1]:443", uid: null },
      false,
      "INVALID_TOKEN CONNECT [::1]:443 uid=-",
    ],
    [
      "a count before the operation",
      ErrorCode.TOKEN_REVOKED,
      { operation: "GET https://a.example", principal: "a", tokenless: false, unreported: 3 },
      false,
      "TOKEN_REVOKED (+3 since the last line) GET https://a.example principal=a",
    ],
    [
      "a backslash single and a letter of another script as it is",
      ErrorCode.ACCESS_DENIED,
      {
        operation: `GET ${KEPT}`,
        principal: KEPT,
        tokenless: true,
        trustedBy: "uid",
        handle: KEPT,
      },
      true,
      `ACCESS_DENIED GET ${KEPT} principal=${KEPT} secret=${KEPT} tokenless=uid`,
    ],
  ])(
    "prints a line of plain parts byte for byte as before: %s",
    (_label, code, reported, handles, line) => {
      expect(refusalLine(code, reported, handles)).toBe(`[harpoc] egress proxy: ${line}`);
    },
  );
});

describe("the egress proxy's served line", () => {
  it("prints a method, an origin, a principal and a handle that hold a control character, U+202E and U+2028 escaped, on one line", () => {
    const served: ProxyServed = {
      method: FOREIGN,
      target: `https://${FOREIGN}`,
      status: 200,
      principal: FOREIGN,
      handle: `secret://${FOREIGN}`,
      tokenless: true,
      trustedBy: "uid",
    };

    const line = servedLine(served);

    expect(ESCAPED_CLASS.test(line)).toBe(false);
    expect(line).toBe(
      `[audit] proxy ${FOREIGN_SHOWN} https://${FOREIGN_SHOWN} → 200 principal=${FOREIGN_SHOWN} secret=secret://${FOREIGN_SHOWN} tokenless=uid`,
    );
  });

  it.each<[string, ProxyServed, string]>([
    [
      "a brokered request",
      {
        method: "GET",
        target: "https://api.github.com",
        status: 200,
        principal: "agent1",
        handle: "secret://gh-pat",
        tokenless: false,
      },
      "GET https://api.github.com → 200 principal=agent1 secret=secret://gh-pat",
    ],
    [
      "a pass-through, a principal that is no agent name",
      {
        method: "POST",
        target: "https://api.github.com:8443",
        status: 404,
        principal: undefined,
        tokenless: false,
      },
      "POST https://api.github.com:8443 → 404 principal=-",
    ],
    [
      "a blind tunnel by a declared uid",
      {
        method: "CONNECT",
        target: "upstream.example:443",
        status: 200,
        principal: "agent1",
        tokenless: true,
        trustedBy: "uid",
      },
      "CONNECT upstream.example:443 → 200 principal=agent1 tokenless=uid",
    ],
    [
      "a backslash single and a letter of another script as it is",
      {
        method: KEPT,
        target: KEPT,
        status: 201,
        principal: KEPT,
        handle: KEPT,
        tokenless: true,
        trustedBy: "socket",
      },
      `${KEPT} ${KEPT} → 201 principal=${KEPT} secret=${KEPT} tokenless=socket`,
    ],
  ])("prints a line of plain parts byte for byte as before: %s", (_label, served, line) => {
    expect(servedLine(served)).toBe(`[audit] proxy ${line}`);
  });

  it("prints a principal that is null at run time as - (a hook's object is no proof of its type)", () => {
    const served = {
      method: "GET",
      target: "https://api.github.com",
      status: 200,
      principal: null,
      tokenless: false,
    } as unknown as ProxyServed;

    expect(servedLine(served)).toBe("[audit] proxy GET https://api.github.com → 200 principal=-");
  });
});

describe("the egress proxy's line for a failed handshake", () => {
  it("prints an agent that holds a control character, U+202E and U+2028 escaped, on one line", () => {
    const line = handshakeFailedLine({ agent: FOREIGN, keyAlgorithm: "ML-DSA-65" });

    expect(ESCAPED_CLASS.test(line)).toBe(false);
    expect(line).toBe(
      `[harpoc] egress proxy: ${FOREIGN_SHOWN}'s TLS handshake failed on the ML-DSA-65 chain — a client that cannot use that chain is named with --proxy-classical agent=${FOREIGN_SHOWN}`,
    );
  });
});
