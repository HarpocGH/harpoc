import type { IncomingMessage } from "node:http";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { allZero } from "@harpoc/test-utils";
import { createAdmission } from "./admission.js";
import type { Authenticated } from "./admission.js";
import type { Refusal } from "./proxy-refusal.js";
import { allocatedBy } from "./__fixtures__/allocations.js";
import { TOKENS, engineDouble } from "./__fixtures__/engine-double.js";
import type { EngineDouble } from "./__fixtures__/engine-double.js";

const PAIR = `harpoc:${TOKENS.use}`;
const NON_ASCII_TOKEN = "t\u00f6k-use";
const MALFORMED = {
  status: 401,
  code: ErrorCode.INVALID_TOKEN,
  message: "Malformed Proxy-Authorization header",
};

function admitBasic(double: EngineDouble, credentials: string): Promise<Authenticated | Refusal> {
  const admission = createAdmission({
    engine: double.engine,
    peerUid: async () => undefined,
    trustedUids: new Map(),
    report: () => undefined,
  });
  const req = {
    headers: { "proxy-authorization": `Basic ${credentials}` },
    socket: { remoteAddress: "127.0.0.1" },
  } as unknown as IncomingMessage;
  return admission.admit(req, undefined);
}

function refusalOf(admitted: Authenticated | Refusal): {
  status: number;
  code: string;
  message: string;
} {
  const refusal = admitted as Refusal;
  return { status: refusal.status, code: refusal.error.code, message: refusal.error.message };
}

describe("admission — a Basic credential is decoded through buffers of the admission's own", () => {
  let alloc: MockInstance<typeof Buffer.alloc>;
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    alloc = vi.spyOn(Buffer, "alloc");
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    alloc.mockRestore();
    from.mockRestore();
  });

  it("the pair's decode and its UTF-8 check each take a buffer of their own, zero once admitted, and the token is verified as sent", async () => {
    const double = engineDouble();
    const credentials = Buffer.from(PAIR, "utf8").toString("base64");
    alloc.mockClear();
    from.mockClear();

    const admitted = await admitBasic(double, credentials);

    const buffers = allocatedBy(alloc);
    expect((admitted as { raw?: string }).raw).toBe(TOKENS.use);
    expect(double.verifyToken.mock.calls).toEqual([[TOKENS.use]]);
    expect(buffers.map((buffer) => buffer.length)).toEqual([
      Buffer.byteLength(credentials, "base64"),
      Buffer.byteLength(PAIR, "utf8"),
    ]);
    expect(buffers.every(allZero)).toBe(true);
    expect(from.mock.calls.filter((args) => args[0] === credentials)).toHaveLength(0);
  });

  it("a pair whose bytes are no UTF-8 is malformed, 401, nothing verified, and its buffers zero", async () => {
    const double = engineDouble();
    const credentials = Buffer.from([0x68, 0x3a, 0xff, 0x61]).toString("base64");
    alloc.mockClear();

    const admitted = await admitBasic(double, credentials);

    expect(refusalOf(admitted)).toEqual(MALFORMED);
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expect(allocatedBy(alloc).length).toBeGreaterThan(0);
    expect(allocatedBy(alloc).every(allZero)).toBe(true);
  });

  it("a credential that is no canonical base64 is malformed, 401, nothing verified, and its buffer zero", async () => {
    const double = engineDouble();
    const credentials = Buffer.from(PAIR, "utf8").toString("base64").replace(/=+$/, "");
    alloc.mockClear();

    const admitted = await admitBasic(double, credentials);

    expect(refusalOf(admitted)).toEqual(MALFORMED);
    expect(double.verifyToken).toHaveBeenCalledTimes(0);
    expect(allocatedBy(alloc).length).toBeGreaterThan(0);
    expect(allocatedBy(alloc).every(allZero)).toBe(true);
  });

  it("a token with a character beyond ASCII is handed to the verification as decoded", async () => {
    const double = engineDouble();

    const admitted = await admitBasic(
      double,
      Buffer.from(`anyone:${NON_ASCII_TOKEN}`, "utf8").toString("base64"),
    );

    expect(double.verifyToken.mock.calls).toEqual([[NON_ASCII_TOKEN]]);
    expect(refusalOf(admitted)).toEqual({
      status: 401,
      code: ErrorCode.INVALID_TOKEN,
      message: "Invalid token format",
    });
  });
});
