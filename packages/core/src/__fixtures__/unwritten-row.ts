import { expect } from "vitest";
import type { VaultError } from "@harpoc/shared";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";

export const UNWRITTEN_TEXT = "the audit write failed unexpectedly";

export async function expectUnwritten(fn: () => unknown): Promise<VaultError> {
  const err = await expectVaultError(fn, ErrorCode.INTERNAL_ERROR);
  expect(err.message).toBe(UNWRITTEN_TEXT);
  return err;
}
