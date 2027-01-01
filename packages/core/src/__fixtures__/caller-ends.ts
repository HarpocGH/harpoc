import { vi } from "vitest";
import type { AccessInterface, CallerContext, VaultApiToken } from "@harpoc/shared";
import { callerFromToken } from "@harpoc/shared";
import type { VaultEngineOptions } from "../vault-engine.js";
import { VaultEngine } from "../vault-engine.js";
import { storeOf } from "./engine-seams.js";
import { nameIndex } from "./name-index-stub.js";

/**
 * The caller of a token the vault signed, its claims read without a verification: what an
 * interface holds once it has admitted the token, whatever has become of it since.
 */
export function callerOf(token: string, iface: AccessInterface = "rest"): CallerContext {
  const claims = Buffer.from(token.split(".")[1] as string, "base64url").toString("utf8");
  return callerFromToken(JSON.parse(claims) as VaultApiToken, iface);
}

/**
 * A second engine on `engine`'s database, unlocked as another process would be (test seam —
 * private field). It joins `opened`, which the suite destroys ahead of its directory.
 */
export async function elsewhere(engine: VaultEngine, opened: VaultEngine[]): Promise<VaultEngine> {
  const { dbPath, sessionPath } = (engine as unknown as { options: VaultEngineOptions }).options;
  const other = new VaultEngine({
    dbPath,
    sessionPath: `${sessionPath}.elsewhere-${opened.length}`,
  });
  opened.push(other);
  await other.unlock("password");
  return other;
}

/**
 * Run `commit` right before the engine's nth transaction from now begins: behind a write's
 * judgement, ahead of its write. An audit row written outside a transaction counts as one.
 */
export function beforeTransaction(engine: VaultEngine, nth: number, commit: () => void): void {
  const store = storeOf(engine);
  const transaction = store.transaction.bind(store);
  let begun = 0;
  vi.spyOn(store, "transaction").mockImplementation((fn) => {
    begun += 1;
    if (begun === nth) commit();
    return transaction(fn);
  });
}

/**
 * Run `call`, held in its nth name-index derivation while `meanwhile` runs; it rejects where the
 * call ends without that derivation. The suite mocks `crypto/key-hierarchy.js` with
 * `nameIndexHeldStub`.
 */
export async function heldAt<T>(
  nth: number,
  call: () => Promise<T> | T,
  meanwhile: () => unknown,
): Promise<T> {
  const held = nameIndex.hold(nth);
  const running = Promise.resolve().then(call);
  running.catch(() => undefined);
  try {
    await Promise.race([
      held.entered,
      running.then(() => Promise.reject(new Error("the call derived no such name index"))),
    ]);
    await meanwhile();
  } finally {
    held.release();
  }
  return running;
}
