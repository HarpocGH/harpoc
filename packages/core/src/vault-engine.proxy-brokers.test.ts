import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, OAuthProviderConfig, Permission } from "@harpoc/shared";
import {
  AAD_CONNECTION_CONFIG,
  AAD_DEK_WRAP,
  AAD_INJECTION_POLICY,
  AAD_METADATA,
  AAD_NAME_ENCRYPTION,
  AAD_OAUTH_ACCESS_TOKEN,
  AAD_OAUTH_CLIENT_ID,
  AAD_OAUTH_CLIENT_SECRET,
  AAD_OAUTH_REFRESH_TOKEN,
  AuditEventType,
  callerFromToken,
  ErrorCode,
  SecretStatus,
  SecretType,
} from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import { decryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  nonReadAuditCount,
  registerAgents,
  storeInjectionPolicyBlob,
} from "./__fixtures__/engine-seams.js";
import type { SqliteStore } from "./storage/sqlite-store.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/aes-gcm.js", async (importOriginal) =>
  (await import("./__fixtures__/aes-gcm-recorder.js")).aesGcmRecorder(importOriginal),
);

const API = "https://api.example.com";
const API_ENTRY = "https://api.example.com/*";
const FIXED_TEXT = "the blind tunnel's admission failed unexpectedly";

let tempDir: string;
let engine: VaultEngine;

const liveStore = (): SqliteStore => (engine as unknown as { store: SqliteStore }).store;

function agent(id: string): CallerContext {
  return { principal_type: "agent", principal_id: id, interface: "proxy" };
}

/** A secret allowed for `entries`, with the proxy opted in unless `proxy` is false; its id. */
async function secretFor(name: string, entries: string[], proxy = true): Promise<string> {
  await engine.createSecret({
    name,
    type: SecretType.API_KEY,
    value: new Uint8Array(Buffer.from(`${name}-value`)),
  });
  await engine.setInjectionPolicy(`secret://${name}`, { url_allowlist: entries, proxy });
  return engine.resolveSecretId(`secret://${name}`);
}

function grant(secretId: string, principalId: string, permissions: Permission[]): void {
  registerAgents(engine, principalId);
  engine.grantPolicy({ secretId, principalType: "agent", principalId, permissions }, "test-admin");
}

function oauthConfig(): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: "https://github.com/login/oauth/access_token",
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "my-client-id",
    client_secret: "my-client-secret",
    scopes: ["repo"],
  };
}

function vaultReadCount(): number {
  const row = liveStore()
    .db.prepare("SELECT COUNT(*) AS count FROM audit_log WHERE event_type = ?")
    .get(AuditEventType.VAULT_READ) as { count: number };
  return row.count;
}

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-brokers-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("proxyBrokersAuthority — whose grants count", () => {
  it("is true for a use grant on a secret the proxy brokers to that host", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(true);
  });

  it("is true for an admin grant alone", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "alice", ["admin"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(true);
  });

  it("is true for a project grant under a project-scoped token's caller", async () => {
    const secretId = await secretFor("gh", [API_ENTRY]);
    engine.grantPolicy(
      { secretId, principalType: "project", principalId: "api", permissions: ["use"] },
      "test-admin",
    );
    registerAgents(engine, "bob");
    const token = engine.verifyToken(
      engine.createToken("bob", ["use"], 3_600_000, { project: "api" }),
    );

    expect(engine.proxyBrokersAuthority(callerFromToken(token, "proxy"), API)).toBe(true);
    expect(engine.proxyBrokersAuthority(agent("bob"), API)).toBe(false);
  });

  it("is true for an OAuth token's secret, which the proxy brokers", async () => {
    const { secretId } = await engine.createOAuthSecret("oauth", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * 60_000);
    await engine.setInjectionPolicy("secret://oauth", { url_allowlist: [API_ENTRY], proxy: true });
    grant(secretId, "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(true);
  });

  it("is false without a grant: none, or read and list alone", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "carol", ["read", "list"]);
    registerAgents(engine, "dave");

    expect(engine.proxyBrokersAuthority(agent("carol"), API)).toBe(false);
    expect(engine.proxyBrokersAuthority(agent("dave"), API)).toBe(false);
  });
});

describe("proxyBrokersAuthority — which secrets count", () => {
  it("is false for a secret whose policy keeps the proxy off", async () => {
    grant(await secretFor("gh", [API_ENTRY], false), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(false);
  });

  it("is false for a revoked secret, which keeps its grant and its policy", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "alice", ["use"]);
    await engine.revokeSecret("secret://gh");

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(false);
  });

  it("is false for a secret expired by the clock, and writes no lazy expiry", async () => {
    const secretId = await secretFor("gh", [API_ENTRY]);
    grant(secretId, "alice", ["use"]);
    liveStore().updateSecret(secretId, { expires_at: Date.now() - 1_000 });
    const rows = nonReadAuditCount(engine);

    expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(false);
    expect(liveStore().getSecret(secretId)?.status).toBe(SecretStatus.ACTIVE);
    expect(nonReadAuditCount(engine)).toBe(rows);
  });
});

describe("proxyBrokersAuthority — the allowlist's scheme, host and port", () => {
  it("is false for a port the entry does not name", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), `${API}:8443`)).toBe(false);
  });

  it("is false for an http entry asked its https reading", async () => {
    grant(await secretFor("local", ["http://127.0.0.1:9000/*"]), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), "https://127.0.0.1:9000")).toBe(false);
  });

  it("takes a *. entry as the allowlist takes it", async () => {
    grant(await secretFor("wide", ["https://*.example.com/*"]), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), "https://a.example.com")).toBe(true);
    expect(engine.proxyBrokersAuthority(agent("alice"), "https://example.org")).toBe(false);
  });

  it("is true for a bracketed IPv6 entry asked the origin the URL parser spells", async () => {
    grant(await secretFor("v6", ["https://[2001:db8::1]/*"]), "alice", ["use"]);

    expect(engine.proxyBrokersAuthority(agent("alice"), "https://[2001:db8::1]")).toBe(true);
  });
});

describe("proxyBrokersAuthority — its refusals and faults", () => {
  it.each(["not a url", "http://api.example.com", "https://api.example.com/x"])(
    "refuses %s INVALID_INPUT, no row",
    async (origin) => {
      grant(await secretFor("gh", [API_ENTRY]), "alice", ["use"]);
      const rows = nonReadAuditCount(engine);

      await expectVaultError(
        () => engine.proxyBrokersAuthority(agent("alice"), origin),
        ErrorCode.INVALID_INPUT,
      );
      expect(nonReadAuditCount(engine)).toBe(rows);
    },
  );

  it("is VAULT_LOCKED on a sealed engine", async () => {
    grant(await secretFor("gh", [API_ENTRY]), "alice", ["use"]);
    await engine.lock();

    await expectVaultError(
      () => engine.proxyBrokersAuthority(agent("alice"), API),
      ErrorCode.VAULT_LOCKED,
    );
  });

  it("a granted secret's damaged policy leaves as INTERNAL_ERROR with the fixed text, no secret id and no row", async () => {
    const secretId = await secretFor("gh", [API_ENTRY]);
    grant(secretId, "alice", ["use"]);
    storeInjectionPolicyBlob(engine, secretId, undefined, { raw: "not json" });
    const rows = nonReadAuditCount(engine);

    const err = await expectVaultError(
      () => engine.proxyBrokersAuthority(agent("alice"), API),
      ErrorCode.INTERNAL_ERROR,
    );
    expect(err.message).toBe(FIXED_TEXT);
    expect(err.details).toBeUndefined();
    expect(err.message.includes(secretId)).toBe(false);
    expect(nonReadAuditCount(engine)).toBe(rows);
  });
});

describe("proxyBrokersAuthority — what it leaves", () => {
  /** A `use` secret, one with the proxy off and an OAuth token's, each granted `use`; their ids. */
  async function grantedEverywhere(): Promise<string[]> {
    const ids = [await secretFor("gh", [API_ENTRY]), await secretFor("off", [API_ENTRY], false)];
    const { secretId } = await engine.createOAuthSecret("oauth", oauthConfig());
    await engine.completeOAuthFlow(secretId, "at-1", "rt-1", Date.now() + 30 * 60_000);
    await engine.setInjectionPolicy("secret://oauth", { url_allowlist: [API_ENTRY], proxy: true });
    ids.push(secretId);
    for (const id of ids) grant(id, "alice", ["use"]);
    return ids;
  }

  it("writes no row of its own: ten answers leave the non-read rows and the vault.read rows as they were", async () => {
    await grantedEverywhere();
    const rows = nonReadAuditCount(engine);
    const reads = vaultReadCount();

    for (let i = 0; i < 5; i++) {
      expect(engine.proxyBrokersAuthority(agent("alice"), API)).toBe(true);
      expect(engine.proxyBrokersAuthority(agent("alice"), "https://example.org")).toBe(false);
    }

    expect(nonReadAuditCount(engine)).toBe(rows);
    expect(vaultReadCount()).toBe(reads);
  });

  it("decrypts policies alone: no key, value, name, metadata, OAuth part or connection config of a granted secret", async () => {
    const ids = await grantedEverywhere();
    resetDecrypted();

    for (let i = 0; i < 5; i++) {
      engine.proxyBrokersAuthority(agent("alice"), API);
      engine.proxyBrokersAuthority(agent("alice"), "https://example.org");
    }

    for (const id of ids) {
      expect(decryptedFor(AAD_INJECTION_POLICY(id)).length).toBeGreaterThan(0);
      for (const aad of [
        AAD_DEK_WRAP(id),
        AAD_NAME_ENCRYPTION(id),
        AAD_METADATA(id),
        AAD_OAUTH_ACCESS_TOKEN(id),
        AAD_OAUTH_REFRESH_TOKEN(id),
        AAD_OAUTH_CLIENT_ID(id),
        AAD_OAUTH_CLIENT_SECRET(id),
        AAD_CONNECTION_CONFIG(id),
      ]) {
        expect(decryptedFor(aad).length, aad).toBe(0);
      }
    }
  });
});
