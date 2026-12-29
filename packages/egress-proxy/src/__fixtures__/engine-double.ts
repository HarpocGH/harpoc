import { vi } from "vitest";
import type { Mock } from "vitest";
import { ErrorCode, TokenPrincipalType, VaultError } from "@harpoc/shared";
import type { VaultApiToken } from "@harpoc/shared";
import type { ProxyLease, ProxyOutcome } from "@harpoc/core";
import type { ProxyEngine } from "../proxy.js";
import { FIXTURE_CA_PEM } from "./upstream-server.js";

/** The credential every recording lease hands out unless a test names another. */
export const SECRET_VALUE = "s3cr3t-Pr0xy-v4lue";

/** The bearer each test sends as `Proxy-Authorization`; the double maps it to a payload or a refusal. */
export const TOKENS = {
  use: "tok-use",
  read: "tok-read",
  project: "tok-project",
  expired: "tok-expired",
  revoked: "tok-revoked",
  sealed: "tok-sealed",
} as const;

function payload(scope: VaultApiToken["scope"], project?: string): VaultApiToken {
  return {
    sub: "agent-a",
    vault_id: "vault-1",
    scope,
    iat: 1,
    exp: 4_102_444_800,
    jti: "jti-1",
    principal_type: TokenPrincipalType.AGENT,
    ...(project === undefined ? {} : { project }),
  };
}

function verify(token: string): VaultApiToken {
  switch (token) {
    case TOKENS.use:
      return payload(["use"]);
    case TOKENS.read:
      return payload(["read"]);
    case TOKENS.project:
      return payload(["use"], "team");
    case TOKENS.expired:
      throw VaultError.tokenExpired();
    case TOKENS.revoked:
      throw VaultError.tokenRevoked();
    case TOKENS.sealed:
      throw VaultError.vaultLocked();
    default:
      throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token format");
  }
}

export interface RecordingLease extends ProxyLease {
  complete: Mock<(outcome: ProxyOutcome) => void>;
}

/** A lease whose `complete` records every call — the exactly-once pins read it, and the outcome it was completed with; `caPem: null` pins no CA; `keptHeaders` a frozen copy of the entries, only where they name any, as the engine's; `pathPrefix` the path placement's prefix it approved, only where given; `pqKeyExchange` only where true, as the engine's. */
export function recordingLease(
  value: string = SECRET_VALUE,
  caPem: string | null = FIXTURE_CA_PEM,
  plainHttp = false,
  keptHeaders: readonly string[] = [],
  pathPrefix?: string,
  pqKeyExchange = false,
): RecordingLease {
  return {
    value: new Uint8Array(Buffer.from(value)),
    ...(caPem === null ? {} : { caPem }),
    ...(plainHttp ? { plainHttp: true as const } : {}),
    ...(keptHeaders.length === 0 ? {} : { keptHeaders: Object.freeze([...keptHeaders]) }),
    ...(pathPrefix === undefined ? {} : { pathPrefix }),
    ...(pqKeyExchange ? { pqKeyExchange: true as const } : {}),
    complete: vi.fn<(outcome: ProxyOutcome) => void>(),
  };
}

/** The outcome each `complete` call was handed, in order. */
export function outcomes(lease: RecordingLease): ProxyOutcome[] {
  return lease.complete.mock.calls.map(([outcome]) => outcome);
}

export interface EngineDouble {
  engine: ProxyEngine;
  verifyToken: Mock<ProxyEngine["verifyToken"]>;
  auditScopeRefusal: Mock<ProxyEngine["auditScopeRefusal"]>;
  auditProxyRefusal: Mock<ProxyEngine["auditProxyRefusal"]>;
  auditProxyPass: Mock<ProxyEngine["auditProxyPass"]>;
  auditServerStart: Mock<ProxyEngine["auditServerStart"]>;
  assertProxyConsumer: Mock<ProxyEngine["assertProxyConsumer"]>;
  proxyBrokersAuthority: Mock<ProxyEngine["proxyBrokersAuthority"]>;
  resolveForProxy: Mock<ProxyEngine["resolveForProxy"]>;
  keptResponseHeaders: Mock<ProxyEngine["keptResponseHeaders"]>;
  checkForProxy: Mock<ProxyEngine["checkForProxy"]>;
  /** Every lease the default `resolveForProxy` handed out, in order. */
  leases: RecordingLease[];
}

/** The engine surface with `resolveForProxy` answering a fresh recording lease per call, `proxyBrokersAuthority` false, `keptResponseHeaders` an empty record and `checkForProxy` `{ allowed: true }`. */
export function engineDouble(): EngineDouble {
  const leases: RecordingLease[] = [];
  const double: EngineDouble = {
    verifyToken: vi.fn<ProxyEngine["verifyToken"]>(verify),
    auditScopeRefusal: vi.fn<ProxyEngine["auditScopeRefusal"]>(),
    auditProxyRefusal: vi.fn<ProxyEngine["auditProxyRefusal"]>(),
    auditProxyPass: vi.fn<ProxyEngine["auditProxyPass"]>(),
    auditServerStart: vi.fn<ProxyEngine["auditServerStart"]>(),
    assertProxyConsumer: vi.fn<ProxyEngine["assertProxyConsumer"]>(),
    proxyBrokersAuthority: vi.fn<ProxyEngine["proxyBrokersAuthority"]>(() => false),
    resolveForProxy: vi.fn<ProxyEngine["resolveForProxy"]>(async () => {
      const lease = recordingLease();
      leases.push(lease);
      return lease;
    }),
    keptResponseHeaders: vi.fn<ProxyEngine["keptResponseHeaders"]>(async () => ({
      headers: {},
      omitted: [],
    })),
    checkForProxy: vi.fn<ProxyEngine["checkForProxy"]>(async () => ({ allowed: true })),
    leases,
    engine: undefined as unknown as ProxyEngine,
  };
  double.engine = {
    verifyToken: double.verifyToken,
    auditScopeRefusal: double.auditScopeRefusal,
    auditProxyRefusal: double.auditProxyRefusal,
    auditProxyPass: double.auditProxyPass,
    auditServerStart: double.auditServerStart,
    assertProxyConsumer: double.assertProxyConsumer,
    proxyBrokersAuthority: double.proxyBrokersAuthority,
    resolveForProxy: double.resolveForProxy,
    keptResponseHeaders: double.keptResponseHeaders,
    checkForProxy: double.checkForProxy,
  };
  return double;
}

/** `double`'s `verifyToken` from here on answers `token` with `TOKENS.use`'s claims overlaid by `claims`, and every other token as it answered before. */
export function verifyAs(
  double: EngineDouble,
  token: string,
  claims: Partial<VaultApiToken>,
): void {
  const current = double.verifyToken.getMockImplementation() as (token: string) => VaultApiToken;
  double.verifyToken.mockImplementation((given) =>
    given === token ? { ...current(TOKENS.use), ...claims } : current(given),
  );
}
