import { vi } from "vitest";
import {
  AAD_CONNECTION_CONFIG,
  AAD_INJECTION_POLICY,
  AAD_MCP_SERVER_CONFIG,
  AuditEventType,
  ErrorCode,
  SecretType,
  VaultState,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
export { handleUseRows, nonReadAuditCount, registerAgents, slideSettled } from "@harpoc/test-utils";
import { encrypt } from "../crypto/aes-gcm.js";
import type { McpConnectionEntry, McpConnectionRegistry } from "../injection/mcp-registry.js";
import type { RenderControl, RenderPlan, RenderRun } from "../injection/sftp-render.js";
import type { SecretManager } from "../secrets/secret-manager.js";
import type { SessionKeyProtector } from "../session/session-key-protector.js";
import type { SessionManager } from "../session/session-manager.js";
import type { SqliteStore } from "../storage/sqlite-store.js";
import type { SftpRenderSeam, VaultEngine } from "../vault-engine.js";
import { deferred } from "./render-suite.js";

/** The engine's live MCP connection registry (test seam — private field). */
export function registryOf(engine: VaultEngine): McpConnectionRegistry {
  return (engine as unknown as { mcpRegistry: McpConnectionRegistry }).mcpRegistry;
}

/** The engine's live store, read at the call (test seam — private field). */
export function storeOf(engine: VaultEngine): SqliteStore {
  return (engine as unknown as { store: SqliteStore }).store;
}

/**
 * Publish a ready stdio entry into the engine's registry without spawning a
 * child: something live to tear down, closed through `close`.
 */
export async function seedLiveStdioEntry(
  engine: VaultEngine,
  secretId: string,
  close: () => Promise<unknown> = () => Promise.resolve(),
): Promise<void> {
  const client = { onclose: undefined, close };
  await registryOf(engine).acquire(secretId, () =>
    Promise.resolve({
      secretId,
      serverName: "docs",
      transportKind: "stdio",
      client: client as unknown as McpConnectionEntry["client"],
      state: "connecting",
      crashed: false,
      credentialFingerprint: "cred-fp",
      configFingerprint: "config-fp",
      isolation: { network: false, fs: false },
      strictTreeExit: false,
      pqKeyExchange: false,
      spawnedAt: Date.now(),
      lastUsedAt: Date.now(),
    } satisfies McpConnectionEntry),
  );
}

/**
 * Hold the engine's next session read once it has read the file (test seam — private
 * field): `read` settles when the file has been read, the read answers once `release`
 * has run.
 */
export function holdSessionRead(engine: VaultEngine): {
  read: Promise<undefined>;
  release: () => void;
} {
  const manager = (engine as unknown as { sessionManager: SessionManager }).sessionManager;
  const readSession = manager.readSession.bind(manager);
  const read = deferred<undefined>();
  const gate = deferred<undefined>();
  vi.spyOn(manager, "readSession").mockImplementationOnce(async () => {
    const session = await readSession();
    read.resolve(undefined);
    await gate.promise;
    return session;
  });
  return { read: read.promise, release: () => gate.resolve(undefined) };
}

/** Hold the engine's next session write until `release` (test seam — private field); `entered` settles once it has begun. */
export function holdWrite(engine: VaultEngine): {
  entered: Promise<undefined>;
  release: () => void;
} {
  const manager = (engine as unknown as { sessionManager: SessionManager }).sessionManager;
  const write = manager.writeSession.bind(manager);
  const entered = deferred<undefined>();
  const gate = deferred<undefined>();
  vi.spyOn(manager, "writeSession").mockImplementationOnce(async (session) => {
    entered.resolve(undefined);
    await gate.promise;
    return write(session);
  });
  return { entered: entered.promise, release: () => gate.resolve(undefined) };
}

/**
 * Hold the engine in its settle of a session slide until `release` (test seam — private fields):
 * on a live engine a slide of the old session whose write waits — answering null once released,
 * or with `lands` running the manager's own slide then —; a sealed engine runs none, so there the
 * slide is set on the private field. `entered` settles once the engine has begun to settle it.
 */
export function holdSlide(
  engine: VaultEngine,
  options: { lands?: boolean } = {},
): {
  entered: Promise<undefined>;
  release: () => void;
} {
  const at = engine as unknown as {
    sessionManager: SessionManager;
    lastSessionSlideAt: number;
    sessionSlide: Promise<void> | null;
    settleSessionSlide(): Promise<void>;
  };
  const slide = deferred<null>();
  if (engine.getState() === VaultState.UNLOCKED) {
    const extend = at.sessionManager.extendSession.bind(at.sessionManager);
    const spy = vi.spyOn(at.sessionManager, "extendSession");
    if (options.lands === true) {
      spy.mockImplementationOnce(async (...args) => {
        await slide.promise;
        return extend(...args);
      });
    } else {
      spy.mockReturnValueOnce(slide.promise);
    }
    at.lastSessionSlideAt = 0;
    engine.listSecrets();
  } else {
    at.sessionSlide = slide.promise.then(() => undefined);
  }
  const entered = deferred<undefined>();
  const settle = at.settleSessionSlide.bind(engine);
  vi.spyOn(at, "settleSessionSlide").mockImplementationOnce(() => {
    entered.resolve(undefined);
    return settle();
  });
  return { entered: entered.promise, release: () => slide.resolve(null) };
}

/**
 * Give the engine's session manager a session-key protector that refuses every call (test seam —
 * private fields): its next session write throws `SESSION_KEYSTORE_UNAVAILABLE` before any file step.
 */
export function refuseSessionKeyProtector(engine: VaultEngine): void {
  const refuse = (): Promise<Uint8Array> => Promise.reject(new Error("the keystore refused"));
  const manager = (engine as unknown as { sessionManager: SessionManager }).sessionManager;
  (manager as unknown as { protector: SessionKeyProtector }).protector = {
    scheme: "dpapi",
    protect: refuse,
    unprotect: refuse,
  };
}

/** `name` on `target` wrapped: the awaited call goes through, then `wipe` lands before its caller resumes. */
export function wipeDuring(target: object, name: string, wipe: () => Promise<void>): void {
  const methods = target as Record<string, (...args: unknown[]) => Promise<unknown>>;
  const original = (methods[name] as (...args: unknown[]) => Promise<unknown>).bind(target);
  vi.spyOn(methods, name).mockImplementation(async (...args: unknown[]) => {
    const answer = await original(...args);
    await wipe();
    return answer;
  });
}

/** The engine's own copy of its session's expiry, `sessionExpiresAt` (test seam — private field). */
export function ownCopyOf(engine: VaultEngine): number | null {
  return (engine as unknown as { sessionExpiresAt: number | null }).sessionExpiresAt;
}

/** Put `manager` in the place of the engine's session manager (test seam — private field). */
export function useSessionManager(engine: VaultEngine, manager: SessionManager): void {
  (engine as unknown as { sessionManager: SessionManager }).sessionManager = manager;
}

/** The engine's three key buffers, the KEK, the JWT key and the audit key, by reference (test seam — private fields). */
export function liveKeys(engine: VaultEngine): Uint8Array[] {
  const { kek, jwtKey, auditKey } = engine as unknown as {
    kek: Uint8Array | null;
    jwtKey: Uint8Array | null;
    auditKey: Uint8Array | null;
  };
  return [kek, jwtKey, auditKey] as Uint8Array[];
}

/**
 * The synchronous seal (`sealExpired`): the session's expiry moved into the past (test seam —
 * private field), so the next call wipes the keys, closes the store and is refused.
 */
export async function sealAtNextCall(engine: VaultEngine): Promise<void> {
  (engine as unknown as { sessionExpiresAt: number | null }).sessionExpiresAt = Date.now() - 1;
  await expectVaultError(() => engine.listSecrets(), ErrorCode.VAULT_LOCKED);
}

/**
 * Keep every plaintext the engine's live secret manager decrypts — the very
 * `Uint8Array` `getSecretValue` hands the engine, by reference, never a copy —
 * so a test can observe the engine's own wipe of it. The manager is
 * rebuilt on every unlock and session load: install after the last of them.
 */
export function retainDecryptedValues(engine: VaultEngine): Uint8Array[] {
  const manager = (engine as unknown as { secretManager: SecretManager }).secretManager;
  const decrypt = manager.getSecretValue.bind(manager);
  const retained: Uint8Array[] = [];
  manager.getSecretValue = async (...args: Parameters<SecretManager["getSecretValue"]>) => {
    const value = await decrypt(...args);
    retained.push(value);
    return value;
  };
  return retained;
}

/**
 * Store `blob` as a secret's injection policy past `setInjectionPolicy`, which
 * refuses some stored states a suite needs (test seam — private fields); with
 * `raw` that text is stored in place of `blob`'s JSON. Answers the
 * `updated_at` it wrote.
 */
export function storeInjectionPolicyBlob(
  engine: VaultEngine,
  secretId: string,
  blob: unknown,
  options?: { raw?: string },
): number {
  const { kek, store } = engine as unknown as { kek: Uint8Array; store: SqliteStore };
  const enc = encrypt(
    kek,
    new Uint8Array(Buffer.from(options?.raw ?? JSON.stringify(blob), "utf8")),
    AAD_INJECTION_POLICY(secretId),
  );
  const now = Date.now();
  store.upsertInjectionPolicy({
    secret_id: secretId,
    policy_encrypted: enc.ciphertext,
    policy_iv: enc.iv,
    policy_tag: enc.tag,
    created_at: now,
    updated_at: now,
  });
  return now;
}

/**
 * Store `text` as a secret's MCP server config or connection config past its
 * setter, which refuses what does not parse (test seam — private fields).
 */
export function storeConfigBlob(
  engine: VaultEngine,
  kind: "mcp" | "connection",
  secretId: string,
  text: string,
): void {
  const { kek, store } = engine as unknown as { kek: Uint8Array; store: SqliteStore };
  const aad = kind === "mcp" ? AAD_MCP_SERVER_CONFIG(secretId) : AAD_CONNECTION_CONFIG(secretId);
  const enc = encrypt(kek, new Uint8Array(Buffer.from(text, "utf8")), aad);
  const now = Date.now();
  const row = {
    secret_id: secretId,
    config_encrypted: enc.ciphertext,
    config_iv: enc.iv,
    config_tag: enc.tag,
    created_at: now,
    updated_at: now,
  };
  if (kind === "mcp") store.upsertMcpServer(row);
  else store.upsertConnectionConfig(row);
}

/** What the render seam's stand-in answers where its script answers nothing: the file written, no child flag. */
export const RENDER_WRITTEN: RenderRun = {
  kind: "ran",
  outcome: { written: "yes" },
  spawn: { network_isolation: false, fs_isolation: false },
};

/**
 * Replace the engine's render seam (test seam — private field): the client's
 * version and key exchanges pass, `run` records each call's plan and control by reference and
 * answers what `script` answers, `RENDER_WRITTEN` where it answers nothing. A
 * script may wait on a promise its row settles; one that reads the content
 * copies it, since the engine zeroes it once the call has ended.
 */
export function installRenderSeam(
  engine: VaultEngine,
  script?: (plan: RenderPlan, control: RenderControl) => unknown,
  overrides: Partial<SftpRenderSeam> = {},
): { plan: RenderPlan; control: RenderControl }[] {
  const calls: { plan: RenderPlan; control: RenderControl }[] = [];
  (engine as unknown as { sftpRender: SftpRenderSeam }).sftpRender = {
    refuseOldClient: () => Promise.resolve(),
    refuseClassicalClient: () => Promise.resolve([]),
    run: async (plan, control) => {
      calls.push({ plan, control });
      const answer = await script?.(plan, control);
      return (answer ?? RENDER_WRITTEN) as RenderRun;
    },
    ...overrides,
  };
  return calls;
}

/**
 * The number of `vault.read` audit rows, the ones {@link nonReadAuditCount}
 * leaves out, counted in the engine's store (test seam — private field).
 */
export function readAuditCount(engine: VaultEngine): number {
  const row = storeOf(engine)
    .db.prepare("SELECT COUNT(*) AS count FROM audit_log WHERE event_type = ?")
    .get(AuditEventType.VAULT_READ) as { count: number };
  return row.count;
}

/** The `secret.use` rows, of one secret where `id` is given. */
export function secretUseRows(engine: VaultEngine, id?: string) {
  return engine.queryAudit({ eventType: AuditEventType.SECRET_USE, secretId: id });
}

/** Each `secret.use` row's detail and outcome, of one outcome where `success` is given. */
export function useOutcomes(
  engine: VaultEngine,
  success?: boolean,
): { detail: Record<string, unknown> | null; success: boolean }[] {
  return engine
    .queryAudit({ eventType: AuditEventType.SECRET_USE })
    .filter((row) => success === undefined || row.success === success)
    .map((row) => ({ detail: row.detail, success: row.success }));
}

/** An `api_key` secret `name` whose value is `text` (`v` unless given) in UTF-8; its id. */
export async function makeApiKey(engine: VaultEngine, name: string, text = "v"): Promise<string> {
  await engine.createSecret({
    name,
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from(text, "utf8")),
  });
  return engine.resolveSecretId(`secret://${name}`);
}

/** An `api_key` secret `name` holding a copy of `value`, in `project` and expiring at `expiresAt` where given; its id. */
export async function makeProjectSecret(
  engine: VaultEngine,
  value: Uint8Array,
  name: string,
  project?: string,
  expiresAt?: number,
): Promise<string> {
  await engine.createSecret({
    name,
    type: SecretType.API_KEY,
    project,
    value: new Uint8Array(value),
    expiresAt,
  });
  return engine.resolveSecretId(project ? `secret://${project}/${name}` : `secret://${name}`);
}

/** An `api_key` secret `name` handed `value` itself; its id. */
export async function makeSecretWith(
  engine: VaultEngine,
  value: Uint8Array,
  name: string,
): Promise<string> {
  await engine.createSecret({ name, type: SecretType.API_KEY, value });
  return engine.resolveSecretId(`secret://${name}`);
}

/** The times no `Date` holds that a door's refusal rows hand in, each with its kind for the title. */
export const TIMES_NO_DATE_HOLDS: [string, unknown][] = [
  ["NaN", NaN],
  ["a fraction", 1.5],
  ["a number past Date's range", 8_640_000_000_000_001],
  ["a digit text", "1700000000000"],
];

/** The text a door refuses such a time with, `expiresAt` or `ttlMs` leading. */
export function dateMillisRefusal(field: "expiresAt" | "ttlMs"): string {
  return `${field} must be a whole number of milliseconds from -8640000000000000 to 8640000000000000`;
}
