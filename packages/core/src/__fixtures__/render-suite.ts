import { randomBytes } from "node:crypto";
import type { CallerContext, InjectionPolicy, RateLimiter, UseSecretAction } from "@harpoc/shared";
import { PrincipalType } from "@harpoc/shared";
import type { PolicyEngine } from "../access/policy-engine.js";
import type { SecretManager } from "../secrets/secret-manager.js";
import type { SftpRenderSeam, VaultEngine } from "../vault-engine.js";

export const KEY = "secret://deploy-key";
export const BOT = "secret://bot-token";
export const API = "secret://api-key";
export const DB = "secret://db-pass";
export const SLOTS = [BOT, API, DB];
export const RESULT = { type: "sftp_render", status: "written" };

// vault-engine.sftp-render.test.ts's engine-building hook ran past core's 30 s on the loaded
// windows-latest Node 24 leg (ci.yml run 45594869586).
export const HOOK_TIMEOUT_MS = 120_000;

export interface EngineInternals {
  secretManager: SecretManager;
  sftpRender: SftpRenderSeam;
  renderHolds: Set<string>;
  renderSlotLimiter: RateLimiter;
  loadInjectionPolicy: (s: unknown, secretId: string) => InjectionPolicy;
  kek: Uint8Array | null;
  policyEngine: PolicyEngine;
  bootstrapHolds: Map<string, string>;
}

export function internals<T = EngineInternals>(engine: VaultEngine): T {
  return engine as unknown as T;
}

/** An action as an unparsed caller hands it to the engine: no schema has seen it. */
export function unparsed(value: unknown): UseSecretAction {
  return value as UseSecretAction;
}

export function agent(id: string, extra: Partial<CallerContext> = {}): CallerContext {
  return { principal_type: "agent", principal_id: id, interface: "rest", ...extra };
}

export function draw(): string {
  return randomBytes(18).toString("hex");
}

export function bytes(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "utf8"));
}

export function deferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

export function quiet<T>(promise: Promise<T>): Promise<T> {
  promise.catch(() => undefined);
  return promise;
}

export function grant(
  engine: VaultEngine,
  secretId: string,
  principalId: string,
  permissions: ("use" | "read")[],
): void {
  engine.grantPolicy(
    { secretId, principalType: PrincipalType.AGENT, principalId, permissions },
    "test",
  );
}
