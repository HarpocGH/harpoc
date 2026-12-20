import { describe, expect, it } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { TIMES_NO_DATE_HOLDS, dateMillisRefusal } from "./__fixtures__/engine-seams.js";
import { assertExpiresAt, notDateMillis } from "./caller-time.js";

describe("assertExpiresAt", () => {
  it.each([undefined, null, 1, -8_640_000_000_000_000, 8_640_000_000_000_000])(
    "takes %s: no expiry, a past time or an end of Date's range",
    (value) => {
      expect(assertExpiresAt(value)).toBeUndefined();
    },
  );

  it.each(TIMES_NO_DATE_HOLDS)(
    "refuses %s INVALID_INPUT with the expiresAt text",
    async (_kind, value) => {
      const err = await expectVaultError(() => assertExpiresAt(value), ErrorCode.INVALID_INPUT);
      expect(err.message).toBe(dateMillisRefusal("expiresAt"));
    },
  );
});

describe("notDateMillis", () => {
  it("names the field it is handed, ttlMs leading", () => {
    const err = notDateMillis("ttlMs");
    expect(err.code).toBe(ErrorCode.INVALID_INPUT);
    expect(err.message).toBe(dateMillisRefusal("ttlMs"));
  });
});
