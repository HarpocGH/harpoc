import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AAD_CERT_ACME_ACCOUNT,
  AAD_CERT_PRIVATE_KEY,
  AAD_CONNECTION_CONFIG,
  AAD_INJECTION_POLICY,
  AAD_MCP_SERVER_CONFIG,
  AAD_OAUTH_ACCESS_TOKEN,
  AAD_OAUTH_CLIENT_ID,
  AAD_OAUTH_CLIENT_SECRET,
  AAD_OAUTH_REFRESH_TOKEN,
  AuditEventType,
  ErrorCode,
  PrincipalType,
  VaultState,
  connectionConfigSchema,
  injectionPolicyInputSchema,
  mcpServerConfigSchema,
} from "@harpoc/shared";
import type {
  CallerContext,
  ConnectionConfig,
  HttpAction,
  ImapAction,
  InjectionPolicy,
  McpServerConfigInput,
  OAuthProviderConfig,
  ProcessAction,
  SessionFile,
  SmtpAction,
} from "@harpoc/shared";
import { allZero, copiesOf, expectVaultError } from "@harpoc/test-utils";
import { decrypt, encrypt } from "./crypto/aes-gcm.js";
import type { SessionKeyProtector } from "./session/session-key-protector.js";
import { SessionManager } from "./session/session-manager.js";
import type { CertificateRow, OAuthTokenRow, SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyTarget } from "./vault-engine.js";
import { decryptedFor, encryptedFor, resetDecrypted } from "./__fixtures__/aes-gcm-recorder.js";
import {
  registerAgents,
  retainDecryptedValues,
  storeInjectionPolicyBlob,
  storeOf,
  useSessionManager,
} from "./__fixtures__/engine-seams.js";
import { useOAuthEngine } from "./__fixtures__/oauth-engine.js";
import { internals } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

// The session key the engine wraps the live keys with, by reference, and its bytes when it wrapped them.
const wrappingKeys = vi.hoisted(() => [] as { key: Uint8Array; bytes: Uint8Array }[]);

vi.mock("./crypto/aes-gcm.js", async (importOriginal) => {
  const recorder = await (
    await import("./__fixtures__/aes-gcm-recorder.js")
  ).aesGcmRecorder(importOriginal);
  const { AAD_SESSION_KEK } = await import("@harpoc/shared");
  return {
    ...recorder,
    encrypt: (...args: Parameters<typeof recorder.encrypt>) => {
      if (args[2] === AAD_SESSION_KEK) {
        wrappingKeys.push({ key: args[0], bytes: Uint8Array.from(args[0]) });
      }
      return recorder.encrypt(...args);
    },
  };
});

// node's own `createPrivateKey` decodes the caller's PEM through `Buffer.from`, so the calls
// inside a parse are node's and not the engine's.
const keyParses = vi.hoisted(() => [] as { entered: number; returned: number }[]);

vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  const fromCalls = (): number =>
    vi.isMockFunction(Buffer.from) ? vi.mocked(Buffer.from).mock.calls.length : 0;
  return {
    ...actual,
    createPrivateKey: (...args: Parameters<typeof actual.createPrivateKey>) => {
      const entered = fromCalls();
      try {
        return actual.createPrivateKey(...args);
      } finally {
        keyParses.push({ entered, returned: fromCalls() });
      }
    },
  };
});

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "__fixtures__", "certs");
const RSA_KEY_PEM = readFileSync(join(CERTS, "rsa-key.pem"), "utf8");
const RSA_CERT_PEM = readFileSync(join(CERTS, "rsa-cert.pem"), "utf8");
const EC_KEY_PEM = readFileSync(join(CERTS, "ec-key.pem"), "utf8");
const EC_CERT_PEM = readFileSync(join(CERTS, "ec-cert.pem"), "utf8");
const ACME_ACCOUNT_JSON = JSON.stringify({ privateKeyPem: "zq-account-key", accountUrl: "u" });

const VALUE_TEXT = "zq-plaintext-buffers-value";
const CLIENT_ID = "zq-buffers-client-id";
const CLIENT_SECRET = "zq-buffers-client-secret";
const ACCESS_TOKEN = "zq-buffers-access-token";
const REFRESH_TOKEN = "zq-buffers-refresh-token";
const REFRESHED_ACCESS_TOKEN = "zq-buffers-refreshed-access-token";
const REFRESHED_REFRESH_TOKEN = "zq-buffers-refreshed-refresh-token";

const HANDLE = "secret://buffers";
const NOT_JSON = "not json";

const POLICY: Partial<InjectionPolicy> = { url_allowlist: ["https://api.example.test/*"] };
const STORED_POLICY: InjectionPolicy = {
  url_allowlist: ["https://api.example.test/*"],
  command_allowlist: [],
  env_allowlist: [],
  host_allowlist: [],
  response_mode: "filtered",
  response_header_allowlist: [],
  network_isolation: false,
  fs_isolation: false,
  smtp_recipient_allowlist: [],
  imap_read_only: false,
  strict_tree_exit: false,
  proxy: false,
  ssh_agent_socket: false,
  local_dirs: [],
  ssh_bootstrap: null,
  render: { entries: [], approvals: [] },
  kept_response_headers: [],
  proxy_path_prefix: null,
};
const MCP_CONFIG: McpServerConfigInput = {
  server_name: "docs",
  transport: "http",
  protocol: "2025-11-25",
  url: "https://mcp.example.test/mcp",
};
const CONNECTION_CONFIG: ConnectionConfig = { database: { tls_mode: "require" } };

const ctx = useOAuthEngine();
let from: MockInstance<typeof Buffer.from>;

beforeEach(() => {
  resetDecrypted();
  from = vi.spyOn(Buffer, "from");
});

afterEach(() => {
  vi.restoreAllMocks();
});

async function createValueSecret(): Promise<string> {
  await ctx.engine.createSecret({
    name: "buffers",
    type: "api_key",
    value: new TextEncoder().encode(VALUE_TEXT),
  });
  return ctx.engine.resolveSecretId(HANDLE);
}

/** Store `text` as a secret's MCP server or connection config past its setter. */
function storeConfigText(kind: "mcp" | "connection", secretId: string, text: string): void {
  const { kek } = internals(ctx.engine);
  const store = storeOf(ctx.engine);
  const aad = kind === "mcp" ? AAD_MCP_SERVER_CONFIG(secretId) : AAD_CONNECTION_CONFIG(secretId);
  const enc = encrypt(kek as Uint8Array, new TextEncoder().encode(text), aad);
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

function providerConfig(): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: ctx.tokenEndpoint,
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET,
    scopes: ["repo"],
  };
}

async function createOAuthSecret(): Promise<string> {
  return (await ctx.engine.createOAuthSecret("buffers", providerConfig())).secretId;
}

/** The text the stored ciphertext decrypts to under `aad`. */
function storedText(
  sealed: { ciphertext: Uint8Array | null; iv: Uint8Array | null; tag: Uint8Array | null },
  aad: string,
): string {
  const plaintext = decrypt(
    internals(ctx.engine).kek as Uint8Array,
    sealed.ciphertext as Uint8Array,
    sealed.iv as Uint8Array,
    sealed.tag as Uint8Array,
    aad,
  );
  return new TextDecoder().decode(plaintext);
}

/** Every plaintext `decrypt` returned under `aad` is zero, and no `Buffer.from` copied one. */
function expectReadWiped(aad: string): void {
  const plaintexts = decryptedFor(aad);
  expect(plaintexts.length).toBeGreaterThan(0);
  expect(plaintexts.map(allZero)).toEqual(plaintexts.map(() => true));
  expect(plaintexts.map((plaintext) => copiesOf(from, plaintext).length)).toEqual(
    plaintexts.map(() => 0),
  );
}

interface ConfigReader {
  what: string;
  aad: (secretId: string) => string;
  set: () => Promise<void>;
  read: () => Promise<unknown>;
  stored: unknown;
  storeText: (secretId: string, text: string) => void;
  name: string;
}

const CONFIG_READERS: ConfigReader[] = [
  {
    what: "a stored injection policy",
    aad: AAD_INJECTION_POLICY,
    set: () => ctx.engine.setInjectionPolicy(HANDLE, POLICY),
    read: () => ctx.engine.getInjectionPolicy(HANDLE),
    stored: STORED_POLICY,
    storeText: (secretId, text) =>
      storeInjectionPolicyBlob(ctx.engine, secretId, undefined, { raw: text }),
    name: "injection policy",
  },
  {
    what: "an MCP server configuration",
    aad: AAD_MCP_SERVER_CONFIG,
    set: () => ctx.engine.setMcpServerConfig(HANDLE, MCP_CONFIG),
    read: () => ctx.engine.getMcpServerConfig(HANDLE),
    stored: MCP_CONFIG,
    storeText: (secretId, text) => storeConfigText("mcp", secretId, text),
    name: "MCP server config",
  },
  {
    what: "a connection configuration",
    aad: AAD_CONNECTION_CONFIG,
    set: () => ctx.engine.setConnectionConfig(HANDLE, CONNECTION_CONFIG),
    read: () => ctx.engine.getConnectionConfig(HANDLE),
    stored: CONNECTION_CONFIG,
    storeText: (secretId, text) => storeConfigText("connection", secretId, text),
    name: "Connection config",
  },
];

describe("a reader decrypts through decryptText: the plaintext is zero afterwards and was never copied", () => {
  it.each(CONFIG_READERS)("$what, read on success", async (reader) => {
    const secretId = await createValueSecret();
    await reader.set();
    resetDecrypted();

    const answer = await reader.read();

    expect(answer).toEqual(reader.stored);
    expectReadWiped(reader.aad(secretId));
  });

  it.each(CONFIG_READERS)("$what that is not JSON", async (reader) => {
    const secretId = await createValueSecret();
    reader.storeText(secretId, NOT_JSON);
    resetDecrypted();

    const err = await expectVaultError(() => reader.read(), ErrorCode.VAULT_CORRUPTED);

    expect(err.message).toBe(`Vault corrupted: ${reader.name} for secret ${secretId} is not JSON`);
    expectReadWiped(reader.aad(secretId));
  });

  it.each(CONFIG_READERS)("$what that fails its schema", async (reader) => {
    const secretId = await createValueSecret();
    reader.storeText(secretId, JSON.stringify({ ...(reader.stored as object), stray: 1 }));
    resetDecrypted();

    const err = await expectVaultError(() => reader.read(), ErrorCode.VAULT_CORRUPTED);

    expect(err.message).toBe(
      `Vault corrupted: ${reader.name} for secret ${secretId} is malformed (<root>)`,
    );
    expectReadWiped(reader.aad(secretId));
  });

  it("a certificate's private key", async () => {
    const { secretId } = await ctx.engine.importCertificate("buffers-cert", RSA_KEY_PEM, {
      certificatePem: RSA_CERT_PEM,
    });
    resetDecrypted();

    const pem = await ctx.engine.getCertificatePrivateKey(secretId);

    expect(pem === RSA_KEY_PEM).toBe(true);
    expectReadWiped(AAD_CERT_PRIVATE_KEY(secretId));
  });

  it("an ACME account", async () => {
    const { secretId } = await ctx.engine.importCertificate("buffers-acme", EC_KEY_PEM, {
      certificatePem: EC_CERT_PEM,
      acmeIssued: true,
      acmeAccountJson: ACME_ACCOUNT_JSON,
    });
    resetDecrypted();

    const account = await ctx.engine.getAcmeAccount(secretId);

    expect(account === ACME_ACCOUNT_JSON).toBe(true);
    expectReadWiped(AAD_CERT_ACME_ACCOUNT(secretId));
  });
});

interface EncryptSite {
  site: string;
  aad: (secretId: string) => string;
  /** What runs before the recorder is reset; answers the secret's id where it made one. */
  arrange: () => Promise<string | undefined>;
  /** The public call that encrypts; answers the secret's id. */
  act: (arranged: string | undefined) => Promise<string>;
  stored: (
    store: SqliteStore,
    secretId: string,
  ) => {
    ciphertext: Uint8Array | null;
    iv: Uint8Array | null;
    tag: Uint8Array | null;
  };
  text: () => string;
}

const nothing = (): Promise<undefined> => Promise.resolve(undefined);

async function completedOAuthSecret(): Promise<string> {
  const secretId = await createOAuthSecret();
  await ctx.engine.completeOAuthFlow(secretId, ACCESS_TOKEN, REFRESH_TOKEN, Date.now() - 1000);
  ctx.response = {
    status: 200,
    body: {
      access_token: REFRESHED_ACCESS_TOKEN,
      refresh_token: REFRESHED_REFRESH_TOKEN,
      expires_in: 3600,
    },
  };
  return secretId;
}

function oauthRow(store: SqliteStore, secretId: string): OAuthTokenRow {
  return store.getOAuthToken(secretId) as OAuthTokenRow;
}

function certificateRow(store: SqliteStore, secretId: string): CertificateRow {
  return store.getCertificate(secretId) as CertificateRow;
}

const ENCRYPT_SITES: EncryptSite[] = [
  {
    site: "setInjectionPolicy",
    aad: AAD_INJECTION_POLICY,
    arrange: createValueSecret,
    act: async (secretId) => {
      await ctx.engine.setInjectionPolicy(HANDLE, POLICY);
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = store.getInjectionPolicy(secretId);
      return {
        ciphertext: row?.policy_encrypted ?? null,
        iv: row?.policy_iv ?? null,
        tag: row?.policy_tag ?? null,
      };
    },
    text: () => JSON.stringify(injectionPolicyInputSchema.parse(POLICY)),
  },
  {
    site: "setMcpServerConfig",
    aad: AAD_MCP_SERVER_CONFIG,
    arrange: createValueSecret,
    act: async (secretId) => {
      await ctx.engine.setMcpServerConfig(HANDLE, MCP_CONFIG);
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = store.getMcpServer(secretId);
      return {
        ciphertext: row?.config_encrypted ?? null,
        iv: row?.config_iv ?? null,
        tag: row?.config_tag ?? null,
      };
    },
    text: () => JSON.stringify(mcpServerConfigSchema.parse(MCP_CONFIG)),
  },
  {
    site: "setConnectionConfig",
    aad: AAD_CONNECTION_CONFIG,
    arrange: createValueSecret,
    act: async (secretId) => {
      await ctx.engine.setConnectionConfig(HANDLE, CONNECTION_CONFIG);
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = store.getConnectionConfig(secretId);
      return {
        ciphertext: row?.config_encrypted ?? null,
        iv: row?.config_iv ?? null,
        tag: row?.config_tag ?? null,
      };
    },
    text: () => JSON.stringify(connectionConfigSchema.parse(CONNECTION_CONFIG)),
  },
  {
    site: "createOAuthSecret's client id",
    aad: AAD_OAUTH_CLIENT_ID,
    arrange: nothing,
    act: createOAuthSecret,
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return { ciphertext: row.client_id_encrypted, iv: row.client_id_iv, tag: row.client_id_tag };
    },
    text: () => CLIENT_ID,
  },
  {
    site: "createOAuthSecret's client secret",
    aad: AAD_OAUTH_CLIENT_SECRET,
    arrange: nothing,
    act: createOAuthSecret,
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return {
        ciphertext: row.client_secret_encrypted,
        iv: row.client_secret_iv,
        tag: row.client_secret_tag,
      };
    },
    text: () => CLIENT_SECRET,
  },
  {
    site: "completeOAuthFlow's access token",
    aad: AAD_OAUTH_ACCESS_TOKEN,
    arrange: createOAuthSecret,
    act: async (secretId) => {
      await ctx.engine.completeOAuthFlow(
        secretId as string,
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        Date.now() + 3600_000,
      );
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return {
        ciphertext: row.access_token_encrypted,
        iv: row.access_token_iv,
        tag: row.access_token_tag,
      };
    },
    text: () => ACCESS_TOKEN,
  },
  {
    site: "completeOAuthFlow's refresh token",
    aad: AAD_OAUTH_REFRESH_TOKEN,
    arrange: createOAuthSecret,
    act: async (secretId) => {
      await ctx.engine.completeOAuthFlow(
        secretId as string,
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        Date.now() + 3600_000,
      );
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return {
        ciphertext: row.refresh_token_encrypted,
        iv: row.refresh_token_iv,
        tag: row.refresh_token_tag,
      };
    },
    text: () => REFRESH_TOKEN,
  },
  {
    site: "refreshOAuthToken's access token",
    aad: AAD_OAUTH_ACCESS_TOKEN,
    arrange: completedOAuthSecret,
    act: async (secretId) => {
      await ctx.engine.refreshOAuthToken(secretId as string);
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return {
        ciphertext: row.access_token_encrypted,
        iv: row.access_token_iv,
        tag: row.access_token_tag,
      };
    },
    text: () => REFRESHED_ACCESS_TOKEN,
  },
  {
    site: "refreshOAuthToken's refresh token",
    aad: AAD_OAUTH_REFRESH_TOKEN,
    arrange: completedOAuthSecret,
    act: async (secretId) => {
      await ctx.engine.refreshOAuthToken(secretId as string);
      return secretId as string;
    },
    stored: (store, secretId) => {
      const row = oauthRow(store, secretId);
      return {
        ciphertext: row.refresh_token_encrypted,
        iv: row.refresh_token_iv,
        tag: row.refresh_token_tag,
      };
    },
    text: () => REFRESHED_REFRESH_TOKEN,
  },
  {
    site: "importCertificate's private key",
    aad: AAD_CERT_PRIVATE_KEY,
    arrange: nothing,
    act: async () =>
      (
        await ctx.engine.importCertificate("buffers-acme", EC_KEY_PEM, {
          certificatePem: EC_CERT_PEM,
          acmeIssued: true,
          acmeAccountJson: ACME_ACCOUNT_JSON,
        })
      ).secretId,
    stored: (store, secretId) => {
      const row = certificateRow(store, secretId);
      return {
        ciphertext: row.private_key_encrypted,
        iv: row.private_key_iv,
        tag: row.private_key_tag,
      };
    },
    text: () => EC_KEY_PEM,
  },
  {
    site: "importCertificate's ACME account",
    aad: AAD_CERT_ACME_ACCOUNT,
    arrange: nothing,
    act: async () =>
      (
        await ctx.engine.importCertificate("buffers-acme", EC_KEY_PEM, {
          certificatePem: EC_CERT_PEM,
          acmeIssued: true,
          acmeAccountJson: ACME_ACCOUNT_JSON,
        })
      ).secretId,
    stored: (store, secretId) => {
      const row = certificateRow(store, secretId);
      return {
        ciphertext: row.acme_account_encrypted,
        iv: row.acme_account_iv,
        tag: row.acme_account_tag,
      };
    },
    text: () => ACME_ACCOUNT_JSON,
  },
];

describe("a plaintext the engine encrypts goes through encryptText: zero once the call returned", () => {
  it.each(ENCRYPT_SITES)("$site", async (site) => {
    const arranged = await site.arrange();
    resetDecrypted();
    from.mockClear();
    keyParses.length = 0;

    const secretId = await site.act(arranged);

    const textCalls = from.mock.calls.filter(
      (args, at) =>
        args[0] === site.text() &&
        keyParses.every(({ entered, returned }) => at < entered || at >= returned),
    );
    expect(textCalls.length).toBe(0);
    const handed = encryptedFor(site.aad(secretId));
    expect(handed.length).toBe(1);
    expect(handed.map(allZero)).toEqual([true]);
    const text = storedText(site.stored(storeOf(ctx.engine), secretId), site.aad(secretId));
    expect(text === site.text()).toBe(true);
  });
});

const SMTP_ACTION: SmtpAction = {
  type: "smtp",
  host: "smtp.example.com",
  security: "tls",
  from: "ops@example.com",
  to: ["dev@example.com"],
  subject: "build finished",
  text: "green",
};
const SMTP_EXECUTION = {
  result: { type: "smtp", accepted: 1, message_id: "<vault@harpoc>" },
  auditDetails: {
    host: "smtp.example.com",
    from: "ops@example.com",
    recipients: ["dev@example.com"],
    attachment_paths: [],
    attachment_total_bytes: 0,
  },
};
const IMAP_ACTION: ImapAction = {
  type: "imap",
  host: "imap.example.com",
  port: 993,
  mailbox: "INBOX",
  operation: { kind: "search", unseen: true },
};
const IMAP_EXECUTION = {
  result: { type: "imap", operation: "search", uids: [7] },
  auditDetails: { host: "imap.example.com", mailbox: "INBOX", operation: "search", uid_count: 1 },
  sanitized: false,
};
const HTTP_ACTION: HttpAction = {
  type: "http",
  method: "GET",
  url: "https://api.example.test/data",
  injection: { type: "bearer" },
};
const HTTP_RESULT = { type: "http", status: 200, headers: {}, body: "{}" };
const PROCESS_ACTION: ProcessAction = {
  type: "process",
  command: process.execPath,
  args: ["-e", ""],
  env_var: "HARPOC_BUFFERS_VALUE",
};
const PROXY_TARGET: ProxyTarget = {
  method: "GET",
  origin: "https://api.example.test",
  path: "/user",
};
const PROXY_CALLER: CallerContext = {
  principal_type: PrincipalType.AGENT,
  principal_id: "proxy-agent",
  interface: "proxy",
};

/** Where in the spy's calls an injector's stand-in was entered and where it returned, and what it was handed. */
interface InjectorWindow {
  entered?: number;
  returned?: number;
  handed: unknown[];
}

/** Put a stand-in in the place of the engine's injector `field` (test seam — private field). */
function standIn(
  field: "smtpInjector" | "imapInjector" | "httpInjector",
  answer: (handed: unknown[]) => unknown,
): InjectorWindow {
  const window: InjectorWindow = { handed: [] };
  const run = async (...handed: unknown[]): Promise<unknown> => {
    window.entered = from.mock.calls.length;
    window.handed = handed;
    try {
      return answer(handed);
    } finally {
      window.returned = from.mock.calls.length;
    }
  };
  (ctx.engine as unknown as Record<string, unknown>)[field] =
    field === "httpInjector" ? { executeWithSecret: run } : { run };
  return window;
}

/** The spy's calls made in the engine's own frames: before the injector was entered and after it returned. */
function engineCalls(window: InjectorWindow): Set<unknown[]> {
  const calls = from.mock.calls as unknown[][];
  return new Set(
    calls.filter(
      (_, at) =>
        window.entered === undefined || at < window.entered || at >= (window.returned as number),
    ),
  );
}

function engineCopiesOf(window: InjectorWindow, value: Uint8Array): number {
  const own = engineCalls(window);
  return copiesOf(from, value).filter((call) => own.has(call)).length;
}

function tokenEncodings(calls: Iterable<unknown[]>): number {
  return [...calls].filter((args) => args[0] === ACCESS_TOKEN).length;
}

async function usableOAuthSecret(policy: Partial<InjectionPolicy>): Promise<string> {
  const secretId = await createOAuthSecret();
  await ctx.engine.completeOAuthFlow(secretId, ACCESS_TOKEN, REFRESH_TOKEN, Date.now() + 3600_000);
  await ctx.engine.setInjectionPolicy(HANDLE, policy);
  return secretId;
}

describe("the use path decodes the value through a view: no copy in the engine's frames, the value zero at the end", () => {
  it("an SMTP use", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);
    let handedText: unknown;
    const window = standIn("smtpInjector", (handed) => {
      handedText = handed[1];
      return SMTP_EXECUTION;
    });

    const result = await ctx.engine.useSecret(HANDLE, SMTP_ACTION);

    expect(result).toEqual(SMTP_EXECUTION.result);
    expect(handedText === VALUE_TEXT).toBe(true);
    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(engineCopiesOf(window, value)).toBe(0);
    expect(allZero(value)).toBe(true);
  });

  it("an IMAP use", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);
    let handedText: unknown;
    const window = standIn("imapInjector", (handed) => {
      handedText = handed[1];
      return IMAP_EXECUTION;
    });

    const result = await ctx.engine.useSecret(HANDLE, IMAP_ACTION);

    expect(result).toEqual(IMAP_EXECUTION.result);
    expect(handedText === VALUE_TEXT).toBe(true);
    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(engineCopiesOf(window, value)).toBe(0);
    expect(allZero(value)).toBe(true);
  });

  it("a use whose injector throws after the decrypt", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);
    const window = standIn("smtpInjector", () => {
      throw new Error("the injector failed");
    });

    const err = await expectVaultError(
      () => ctx.engine.useSecret(HANDLE, SMTP_ACTION),
      ErrorCode.INTERNAL_ERROR,
    );

    expect(err.message).toBe("the injection context failed unexpectedly");
    expect(window.entered).toBeDefined();
    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(engineCopiesOf(window, value)).toBe(0);
    expect(allZero(value)).toBe(true);
  });

  it("a use whose injector throws after the decrypt and whose failed row cannot be written", async () => {
    await createValueSecret();
    await ctx.engine.setInjectionPolicy(HANDLE, POLICY);
    const retained = retainDecryptedValues(ctx.engine);
    const window = standIn("httpInjector", () => {
      throw new Error("the injector failed");
    });
    const store = storeOf(ctx.engine);
    const insert = store.insertAuditEvent.bind(store);
    vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
      if (args[0].event_type === AuditEventType.SECRET_USE) throw new Error("audit unavailable");
      return insert(...args);
    });

    await expectUnwritten(() => ctx.engine.useSecret(HANDLE, HTTP_ACTION));

    expect(window.entered).toBeDefined();
    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(engineCopiesOf(window, value)).toBe(0);
    expect(allZero(value)).toBe(true);
  });

  it("a process use its injector refuses at the command allowlist: no Buffer.from took the value in the engine or the injector", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);

    await expectVaultError(
      () => ctx.engine.useSecret(HANDLE, PROCESS_ACTION),
      ErrorCode.COMMAND_NOT_ALLOWED,
    );

    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(copiesOf(from, value)).toHaveLength(0);
    expect(allZero(value)).toBe(true);
  });

  it("a use whose stored configuration is corrupted", async () => {
    const secretId = await createValueSecret();
    storeConfigText("connection", secretId, NOT_JSON);
    const retained = retainDecryptedValues(ctx.engine);
    const window = standIn("smtpInjector", () => SMTP_EXECUTION);

    const err = await expectVaultError(
      () => ctx.engine.useSecret(HANDLE, SMTP_ACTION),
      ErrorCode.VAULT_CORRUPTED,
    );

    expect(err.message).toBe(
      `Vault corrupted: Connection config for secret ${secretId} is not JSON`,
    );
    expect(window.entered).toBeUndefined();
    expect(retained.length).toBe(1);
    const value = retained[0] as Uint8Array;
    expect(engineCopiesOf(window, value)).toBe(0);
    expect(allZero(value)).toBe(true);
  });
});

describe("getSecretValue hands its value to the caller, and zeroes the value it hands to no one", () => {
  it("a read that succeeds hands out the decrypted buffer itself, still holding the value", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);

    const value = await ctx.engine.getSecretValue(HANDLE);

    expect(retained.length).toBe(1);
    expect(Object.is(value, retained[0])).toBe(true);
    expect(new TextDecoder().decode(value) === VALUE_TEXT).toBe(true);
  });

  it("a read whose success row cannot be written", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);
    const store = storeOf(ctx.engine);
    const insert = store.insertAuditEvent.bind(store);
    vi.spyOn(store, "insertAuditEvent").mockImplementation((...args) => {
      if (args[0].event_type === AuditEventType.SECRET_READ) throw new Error("audit unavailable");
      return insert(...args);
    });

    await expectUnwritten(() => ctx.engine.getSecretValue(HANDLE));

    expect(retained.length).toBe(1);
    expect(allZero(retained[0] as Uint8Array)).toBe(true);
  });

  it("a read whose logger a lock seals between the decrypt and the row", async () => {
    await createValueSecret();
    const retained = retainDecryptedValues(ctx.engine);
    const manager = internals(ctx.engine).secretManager;
    const decrypt = manager.getSecretValue.bind(manager);
    manager.getSecretValue = async (...args: Parameters<typeof decrypt>) => {
      const value = await decrypt(...args);
      await ctx.engine.lock();
      return value;
    };

    await expectVaultError(() => ctx.engine.getSecretValue(HANDLE), ErrorCode.VAULT_LOCKED);

    expect(ctx.engine.getState()).toBe(VaultState.SEALED);
    expect(retained.length).toBe(1);
    expect(allZero(retained[0] as Uint8Array)).toBe(true);
  });
});

describe("an OAuth access token is encoded straight into a buffer of its own, zero afterwards", () => {
  it("an OAuth secret's use", async () => {
    await usableOAuthSecret({ url_allowlist: ["https://api.example.test/*"] });
    let handedText: string | undefined;
    const window = standIn("httpInjector", (handed) => {
      handedText = new TextDecoder().decode(handed[1] as Uint8Array);
      return HTTP_RESULT;
    });

    const result = await ctx.engine.useSecret(HANDLE, HTTP_ACTION);

    expect(result).toEqual(HTTP_RESULT);
    expect(handedText === ACCESS_TOKEN).toBe(true);
    expect(tokenEncodings(engineCalls(window))).toBe(0);
    expect(allZero(window.handed[1] as Uint8Array)).toBe(true);
  });

  it("an OAuth secret's proxied resolve", async () => {
    const secretId = await usableOAuthSecret({
      url_allowlist: ["https://api.example.test/*"],
      proxy: true,
    });
    registerAgents(ctx.engine, "proxy-agent");
    ctx.engine.grantPolicy(
      { secretId, principalType: "agent", principalId: "proxy-agent", permissions: ["use"] },
      "test-admin",
    );
    const encode = vi.spyOn(TextEncoder.prototype, "encode");

    const lease = await ctx.engine.resolveForProxy(HANDLE, PROXY_CALLER, PROXY_TARGET);
    const leased = new TextDecoder().decode(lease.value);
    lease.complete({ status: 200, sanitized: false });

    expect(leased === ACCESS_TOKEN).toBe(true);
    expect(tokenEncodings(from.mock.calls as unknown[][])).toBe(0);
    const encoded = encode.mock.calls.flatMap((args, at) =>
      args[0] === ACCESS_TOKEN ? [encode.mock.results[at]?.value as Uint8Array] : [],
    );
    expect(encoded.length).toBe(1);
    expect([...encoded, lease.value].map(allZero)).toEqual([true, true]);
  });
});

const SESSION_KEY_B64 = Buffer.from("harpoc-buffers-row-session-key!!").toString("base64");
const WRAP = new TextEncoder().encode("WRAP:");

/** A keystore-scheme protector that wraps by a prefix, in buffers of its own; keeps each key it answers, by reference. */
class PrefixProtector implements SessionKeyProtector {
  readonly scheme = "dpapi" as const;
  readonly answered: Uint8Array[] = [];

  protect(key: Uint8Array): Promise<Uint8Array> {
    const blob = new Uint8Array(WRAP.length + key.length);
    blob.set(WRAP);
    blob.set(key, WRAP.length);
    return Promise.resolve(blob);
  }

  unprotect(blob: Uint8Array): Promise<Uint8Array> {
    const key = new Uint8Array(blob.subarray(WRAP.length));
    this.answered.push(key);
    return Promise.resolve(key);
  }
}

function sessionData(): SessionFile {
  const filler = Buffer.from("zq-wrapped").toString("base64");
  return SessionManager.createSessionData(
    "01890000-0000-7000-8000-000000000008",
    "vault-1",
    SESSION_KEY_B64,
    filler,
    filler,
    filler,
    filler,
    filler,
    filler,
    filler,
    filler,
    filler,
  );
}

/** What each `Buffer.from(base64, "base64")` the spy saw answered, by reference. */
function decodedFrom(base64: string): Uint8Array[] {
  const calls = from.mock.calls as unknown[][];
  return calls.flatMap((args, at) =>
    args[0] === base64 && args[1] === "base64" ? [from.mock.results[at]?.value as Uint8Array] : [],
  );
}

describe("the session key's decoded buffer is the one that is zeroed", () => {
  it("loadSession", async () => {
    const sessionPath = join(dirname(ctx.dbPath), "session.json");
    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    const other = new VaultEngine({ dbPath: ctx.dbPath, sessionPath });
    try {
      expect(await other.loadSession()).toBe(true);

      const decoded = decodedFrom(stored.session_key);
      expect(decoded.length).toBe(1);
      expect(decoded.map(allZero)).toEqual([true]);
    } finally {
      await other.destroy();
    }
  });

  it("SessionManager.writeSession", async () => {
    const manager = new SessionManager(join(dirname(ctx.dbPath), "buffers-session.json"), {
      protector: new PrefixProtector(),
    });

    await manager.writeSession(sessionData());

    const decoded = decodedFrom(SESSION_KEY_B64);
    expect(decoded.length).toBe(1);
    expect(decoded.map(allZero)).toEqual([true]);
  });

  it("SessionManager.readSession", async () => {
    const sessionPath = join(dirname(ctx.dbPath), "buffers-session.json");
    const manager = new SessionManager(sessionPath, { protector: new PrefixProtector() });
    await manager.writeSession(sessionData());
    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    from.mockClear();

    const read = await manager.readSession();

    expect(read?.session_key === SESSION_KEY_B64).toBe(true);
    const decoded = decodedFrom(stored.session_key);
    expect(decoded.length).toBe(1);
    expect(decoded.map(allZero)).toEqual([true]);
  });
});

describe("the raw session key is encoded through a view: no copy of it is made", () => {
  it("an unlock that writes a new session", async () => {
    const sessionPath = join(dirname(ctx.dbPath), "session.json");
    await ctx.engine.lock();
    wrappingKeys.length = 0;

    await ctx.engine.unlock("password");

    expect(wrappingKeys.length).toBe(1);
    const { key, bytes } = wrappingKeys[0] as { key: Uint8Array; bytes: Uint8Array };
    expect(copiesOf(from, key).length).toBe(0);
    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    expect(Buffer.from(stored.session_key, "base64").equals(bytes)).toBe(true);
    const other = new VaultEngine({ dbPath: ctx.dbPath, sessionPath });
    try {
      expect(await other.loadSession()).toBe(true);
      expect(other.getState()).toBe(VaultState.UNLOCKED);
    } finally {
      await other.destroy();
    }
  });

  it("a readSession, through loadSession", async () => {
    const sessionPath = join(dirname(ctx.dbPath), "session.json");
    const protector = new PrefixProtector();
    await ctx.engine.lock();
    useSessionManager(ctx.engine, new SessionManager(sessionPath, { protector }));
    wrappingKeys.length = 0;
    await ctx.engine.unlock("password");
    const { bytes } = wrappingKeys[0] as { key: Uint8Array; bytes: Uint8Array };
    const stored = JSON.parse(readFileSync(sessionPath, "utf8")) as SessionFile;
    const wrapped = Buffer.from(stored.session_key, "base64");
    expect(wrapped.subarray(WRAP.length).equals(bytes)).toBe(true);
    const other = new VaultEngine({ dbPath: ctx.dbPath, sessionPath });
    useSessionManager(other, new SessionManager(sessionPath, { protector }));
    try {
      expect(await other.loadSession()).toBe(true);

      expect(other.getState()).toBe(VaultState.UNLOCKED);
      expect(protector.answered.length).toBe(1);
      const raw = protector.answered[0] as Uint8Array;
      expect(copiesOf(from, raw).length).toBe(0);
      expect(allZero(raw)).toBe(true);
    } finally {
      await other.destroy();
    }
  });
});
