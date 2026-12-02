import { VaultError, vaultText } from "@harpoc/shared";

const unwritten = new WeakSet<VaultError>();

export function unwrittenRow(): VaultError {
  const err = VaultError.internalError(vaultText`the audit write failed unexpectedly`);
  unwritten.add(err);
  return err;
}

export function isUnwrittenRow(err: unknown): boolean {
  return err instanceof VaultError && unwritten.has(err);
}

/** A refusal whose row is written ("recorded" in the audit sense, not `recordOf`'s). */
export function isRecordedRefusal(err: unknown): err is VaultError {
  return err instanceof VaultError && !unwritten.has(err);
}
