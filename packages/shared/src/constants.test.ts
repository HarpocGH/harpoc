import { describe, expect, it } from "vitest";

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  AAD_CERT_ACME_ACCOUNT,
  AAD_CERT_PRIVATE_KEY,
  AAD_DEK_WRAP,
  AAD_MCP_SERVER_CONFIG,
  AAD_METADATA,
  AAD_NAME_ENCRYPTION,
  AAD_SECRET_PAYLOAD,
  AAD_SESSION_JWT,
  AAD_SESSION_KEK,
  AAD_UNLOCK_KEY_WRAP,
  AAD_VAULT_KEK,
  AES_IV_LENGTH,
  AES_KEY_LENGTH,
  AES_TAG_LENGTH,
  ARGON2_HASH_LENGTH,
  ARGON2_MEMORY_COST,
  ARGON2_PARALLELISM,
  ARGON2_TIME_COST,
  ARGON2_VERSION,
  AUDIT_DIR_NAME,
  CERT_EC_CURVES,
  CERT_KEY_ALGORITHMS,
  CERT_ML_DSA_SETS,
  CERT_RSA_BITS,
  CONFIG_FILE_NAME,
  DEFAULT_CERT_KEY,
  DEFAULT_DB_TIMEOUT_MS,
  DEFAULT_GIT_TIMEOUT_MS,
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_PROCESS_TIMEOUT_MS,
  DEFAULT_SESSION_TTL_MS,
  HARPOC_VERSION,
  MAX_HTTP_RESPONSE_BYTES,
  MAX_MCP_CRASH_STDERR_TAIL_CHARS,
  MAX_MCP_STDERR_BYTES,
  MAX_MCP_WRAPPER_FAILURE_CHARS,
  MAX_NAME_LENGTH,
  MAX_PEM_TEXT_BYTES,
  MAX_PROCESS_OUTPUT_BYTES,
  MAX_PROXY_INTERCEPT_TUNNELS,
  MAX_PROXY_PASS_DIAL_ADDRESSES,
  MAX_PROXY_PASS_TUNNELS,
  MAX_PROXY_REFUSAL_OPERATION_CHARS,
  MAX_PROXY_UNTRUSTED_UID_REPORTS,
  MAX_RENDER_APPROVALS,
  MAX_RENDER_ENTRIES,
  MAX_RENDER_HOST_KEYS,
  MAX_RENDER_PATH_BYTES,
  MAX_RENDER_PATH_SEGMENT_BYTES,
  MAX_RENDER_SLOT_OCCURRENCES,
  MAX_RENDER_TEMPLATE_BYTES,
  MAX_RENDER_VALUE_BYTES,
  MAX_UNIX_SOCKET_PATH_BYTES,
  MAX_UNIX_SOCKET_PATH_BYTES_DARWIN,
  MIN_REDACTABLE_FRAGMENT,
  LOCKOUT_DURATIONS_MS,
  LOCKOUT_MAX_ATTEMPTS,
  MAX_SESSION_TTL_MS,
  MAX_UNCONSTRAINED_CA_DAYS,
  OAUTH_FLOW_RECHECK_MS,
  PQ_TLS_GROUPS,
  PQ_TLS_MIN_VERSION,
  PROXY_CONNECT_HOLD_BYTES,
  PROXY_CREDENTIAL_REPORT_MS,
  PROXY_PASS_DIAL_STAGGER_MS,
  PROXY_PASS_TUNNEL_IDLE_MS,
  PROXY_PASS_TUNNEL_RECHECK_MS,
  PROXY_PEER_LOOKUP_REPORT_MS,
  PROXY_PEER_LOOKUP_TIMEOUT_MS,
  PROXY_REFUSED_CONNECT_LINGER_MS,
  PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS,
  PROXY_UNTRUSTED_UID_REPORT_MS,
  RATE_LIMIT_AUTH_ATTEMPTS,
  RATE_LIMIT_AUTH_WINDOW_MS,
  RATE_LIMIT_GLOBAL,
  RATE_LIMIT_PER_SECRET,
  RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS,
  RATE_LIMIT_PROXY_REFUSALS,
  RATE_LIMIT_USE_SECRET,
  RENDER_CONNECT_TIMEOUT_SEC,
  RENDER_SLOT_LIMIT_PER_MINUTE,
  REST_CONNECT_TIMEOUT_MS,
  REST_USE_CLIENT_TIMEOUT_MS,
  SESSION_CLEANUP_INTERVAL_MS,
  SESSION_FILE_NAME,
  SESSION_SLIDE_INTERVAL_MS,
  SQLITE_PRAGMAS,
  SSH_BOOTSTRAP_CONNECT_TIMEOUT_SEC,
  SSH_BOOTSTRAP_TIMEOUT_MS,
  TLS_GROUP_NAME_PATTERN,
  VAULT_AUDIT_ENABLED,
  VAULT_DB_NAME,
  VAULT_DIR_NAME,
  VAULT_VERSION,
  VAULT_VERSION_FLOOR,
  isPqTlsGroup,
} from "./constants.js";

// ---------------------------------------------------------------------------
// AAD functions
// ---------------------------------------------------------------------------

describe("AAD_DEK_WRAP", () => {
  it("returns 'dek-wrap:<secretId>'", () => {
    expect(AAD_DEK_WRAP("abc-123")).toBe("dek-wrap:abc-123");
  });

  it("handles empty string", () => {
    expect(AAD_DEK_WRAP("")).toBe("dek-wrap:");
  });

  it("includes UUID-style ids verbatim", () => {
    const id = "550e8400-e29b-41d4-a716-446655440000";
    expect(AAD_DEK_WRAP(id)).toBe(`dek-wrap:${id}`);
  });
});

describe("AAD_SECRET_PAYLOAD", () => {
  it("returns 'secret-payload:<secretId>:<version>'", () => {
    expect(AAD_SECRET_PAYLOAD("abc", 1)).toBe("secret-payload:abc:1");
  });

  it("handles version 0", () => {
    expect(AAD_SECRET_PAYLOAD("id", 0)).toBe("secret-payload:id:0");
  });

  it("handles empty secretId", () => {
    expect(AAD_SECRET_PAYLOAD("", 5)).toBe("secret-payload::5");
  });
});

describe("AAD_NAME_ENCRYPTION", () => {
  it("returns 'name-enc:<secretId>'", () => {
    expect(AAD_NAME_ENCRYPTION("abc-123")).toBe("name-enc:abc-123");
  });

  it("handles empty string", () => {
    expect(AAD_NAME_ENCRYPTION("")).toBe("name-enc:");
  });
});

describe("AAD_METADATA", () => {
  it("returns 'metadata:<secretId>'", () => {
    expect(AAD_METADATA("abc-123")).toBe("metadata:abc-123");
  });

  it("handles empty string", () => {
    expect(AAD_METADATA("")).toBe("metadata:");
  });
});

describe("AAD_MCP_SERVER_CONFIG", () => {
  it("returns 'mcp-server-config:<secretId>'", () => {
    expect(AAD_MCP_SERVER_CONFIG("abc-123")).toBe("mcp-server-config:abc-123");
  });
});

describe("certificate AADs", () => {
  it("AAD_CERT_PRIVATE_KEY returns 'cert-private-key:<secretId>'", () => {
    expect(AAD_CERT_PRIVATE_KEY("abc-123")).toBe("cert-private-key:abc-123");
  });

  it("AAD_CERT_ACME_ACCOUNT returns 'cert-acme-account:<secretId>'", () => {
    expect(AAD_CERT_ACME_ACCOUNT("abc-123")).toBe("cert-acme-account:abc-123");
  });

  it("keeps the two certificate fields in separate AAD domains", () => {
    expect(AAD_CERT_PRIVATE_KEY("same-id")).not.toBe(AAD_CERT_ACME_ACCOUNT("same-id"));
  });
});

// ---------------------------------------------------------------------------
// Static AAD strings
// ---------------------------------------------------------------------------

describe("static AAD strings", () => {
  it("AAD_VAULT_KEK", () => {
    expect(AAD_VAULT_KEK).toBe("vault-kek");
  });

  it("AAD_SESSION_KEK", () => {
    expect(AAD_SESSION_KEK).toBe("session-kek");
  });

  it("AAD_SESSION_JWT", () => {
    expect(AAD_SESSION_JWT).toBe("session-jwt");
  });

  it("AAD_UNLOCK_KEY_WRAP", () => {
    expect(AAD_UNLOCK_KEY_WRAP).toBe("vault-kek-unlock-key");
  });
});

// ---------------------------------------------------------------------------
// Crypto: Argon2id
// ---------------------------------------------------------------------------

describe("Argon2id constants", () => {
  it("ARGON2_MEMORY_COST is 2097152 (2 GiB, RFC 9106 high-security profile)", () => {
    expect(ARGON2_MEMORY_COST).toBe(2_097_152);
  });

  it("ARGON2_TIME_COST is 1", () => {
    expect(ARGON2_TIME_COST).toBe(1);
  });

  it("ARGON2_PARALLELISM is 4", () => {
    expect(ARGON2_PARALLELISM).toBe(4);
  });

  it("ARGON2_HASH_LENGTH is 32 (256 bits)", () => {
    expect(ARGON2_HASH_LENGTH).toBe(32);
  });

  it("ARGON2_VERSION is 0x13 (v1.3)", () => {
    expect(ARGON2_VERSION).toBe(0x13);
  });
});

// ---------------------------------------------------------------------------
// Crypto: AES-256-GCM
// ---------------------------------------------------------------------------

describe("AES-256-GCM constants", () => {
  it("AES_KEY_LENGTH is 32 (256 bits)", () => {
    expect(AES_KEY_LENGTH).toBe(32);
  });

  it("AES_IV_LENGTH is 12 (96 bits)", () => {
    expect(AES_IV_LENGTH).toBe(12);
  });

  it("AES_TAG_LENGTH is 16 (128 bits)", () => {
    expect(AES_TAG_LENGTH).toBe(16);
  });
});

// ---------------------------------------------------------------------------
// Path constants
// ---------------------------------------------------------------------------

describe("path constants", () => {
  it("VAULT_DIR_NAME", () => {
    expect(VAULT_DIR_NAME).toBe(".harpoc");
  });

  it("VAULT_DB_NAME", () => {
    expect(VAULT_DB_NAME).toBe("default.vault.db");
  });

  it("SESSION_FILE_NAME", () => {
    expect(SESSION_FILE_NAME).toBe("session.json");
  });

  it("CONFIG_FILE_NAME", () => {
    expect(CONFIG_FILE_NAME).toBe("config.json");
  });

  it("AUDIT_DIR_NAME", () => {
    expect(AUDIT_DIR_NAME).toBe("audit");
  });
});

// ---------------------------------------------------------------------------
// Session timing
// ---------------------------------------------------------------------------

describe("session timing constants", () => {
  it("DEFAULT_SESSION_TTL_MS is 15 minutes", () => {
    expect(DEFAULT_SESSION_TTL_MS).toBe(15 * 60 * 1_000);
  });

  it("MAX_SESSION_TTL_MS is 24 hours", () => {
    expect(MAX_SESSION_TTL_MS).toBe(24 * 60 * 60 * 1_000);
  });

  it("SESSION_SLIDE_INTERVAL_MS is 30 seconds", () => {
    expect(SESSION_SLIDE_INTERVAL_MS).toBe(30_000);
  });

  it("SESSION_CLEANUP_INTERVAL_MS is 30 seconds", () => {
    expect(SESSION_CLEANUP_INTERVAL_MS).toBe(30_000);
  });
});

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

describe("rate limit constants", () => {
  it("RATE_LIMIT_GLOBAL is 1000 per minute", () => {
    expect(RATE_LIMIT_GLOBAL).toBe(1_000);
  });

  it("RATE_LIMIT_PER_SECRET is 60 per minute", () => {
    expect(RATE_LIMIT_PER_SECRET).toBe(60);
  });

  it("RATE_LIMIT_AUTH_ATTEMPTS is 10", () => {
    expect(RATE_LIMIT_AUTH_ATTEMPTS).toBe(10);
  });

  it("RATE_LIMIT_AUTH_WINDOW_MS is 5 minutes", () => {
    expect(RATE_LIMIT_AUTH_WINDOW_MS).toBe(5 * 60 * 1_000);
  });

  it("RATE_LIMIT_USE_SECRET is 120 per minute", () => {
    expect(RATE_LIMIT_USE_SECRET).toBe(120);
  });

  it("RATE_LIMIT_PROXY_REFUSALS is 60 per window", () => {
    expect(RATE_LIMIT_PROXY_REFUSALS).toBe(60);
  });

  it("RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS is 1 minute", () => {
    expect(RATE_LIMIT_PROXY_REFUSAL_WINDOW_MS).toBe(60_000);
  });

  it("MAX_PROXY_REFUSAL_OPERATION_CHARS is 300", () => {
    expect(MAX_PROXY_REFUSAL_OPERATION_CHARS).toBe(300);
  });
});

// ---------------------------------------------------------------------------
// Egress proxy
// ---------------------------------------------------------------------------

describe("egress proxy constants", () => {
  it("MAX_PROXY_PASS_TUNNELS is 64 per principal", () => {
    expect(MAX_PROXY_PASS_TUNNELS).toBe(64);
  });

  it("PROXY_PASS_TUNNEL_IDLE_MS is 10 minutes", () => {
    expect(PROXY_PASS_TUNNEL_IDLE_MS).toBe(600_000);
  });

  it("PROXY_PASS_TUNNEL_RECHECK_MS is 30 seconds", () => {
    expect(PROXY_PASS_TUNNEL_RECHECK_MS).toBe(30_000);
  });

  it("PROXY_PEER_LOOKUP_TIMEOUT_MS is 2 seconds", () => {
    expect(PROXY_PEER_LOOKUP_TIMEOUT_MS).toBe(2_000);
  });

  it("PROXY_PEER_LOOKUP_REPORT_MS is 1 minute", () => {
    expect(PROXY_PEER_LOOKUP_REPORT_MS).toBe(60_000);
  });

  it("PROXY_UNTRUSTED_UID_REPORT_MS is 1 minute", () => {
    expect(PROXY_UNTRUSTED_UID_REPORT_MS).toBe(60_000);
  });

  it("MAX_PROXY_UNTRUSTED_UID_REPORTS is 64 uids", () => {
    expect(MAX_PROXY_UNTRUSTED_UID_REPORTS).toBe(64);
  });

  it("PROXY_CREDENTIAL_REPORT_MS is 1 minute", () => {
    expect(PROXY_CREDENTIAL_REPORT_MS).toBe(60_000);
  });

  it("MAX_PROXY_PASS_DIAL_ADDRESSES is 4", () => {
    expect(MAX_PROXY_PASS_DIAL_ADDRESSES).toBe(4);
  });

  it("PROXY_PASS_DIAL_STAGGER_MS is 250 ms", () => {
    expect(PROXY_PASS_DIAL_STAGGER_MS).toBe(250);
  });

  it("PROXY_CONNECT_HOLD_BYTES is 64 KiB", () => {
    expect(PROXY_CONNECT_HOLD_BYTES).toBe(65_536);
  });

  it("PROXY_REFUSED_CONNECT_LINGER_MS is 10 seconds", () => {
    expect(PROXY_REFUSED_CONNECT_LINGER_MS).toBe(10_000);
  });

  it("PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS is 5 seconds", () => {
    expect(PROXY_TUNNEL_KEEP_ALIVE_MARGIN_MS).toBe(5_000);
  });

  it("MAX_PROXY_INTERCEPT_TUNNELS is 256 per principal", () => {
    expect(MAX_PROXY_INTERCEPT_TUNNELS).toBe(256);
  });
});

// ---------------------------------------------------------------------------
// OAuth flows
// ---------------------------------------------------------------------------

describe("OAuth flow constants", () => {
  it("OAUTH_FLOW_RECHECK_MS is 5 seconds", () => {
    expect(OAUTH_FLOW_RECHECK_MS).toBe(5_000);
  });
});

// ---------------------------------------------------------------------------
// Lockout
// ---------------------------------------------------------------------------

describe("lockout constants", () => {
  it("LOCKOUT_MAX_ATTEMPTS is 5", () => {
    expect(LOCKOUT_MAX_ATTEMPTS).toBe(5);
  });

  it("LOCKOUT_DURATIONS_MS has 3 entries", () => {
    expect(LOCKOUT_DURATIONS_MS).toHaveLength(3);
  });

  it("LOCKOUT_DURATIONS_MS[0] is 30 seconds", () => {
    expect(LOCKOUT_DURATIONS_MS[0]).toBe(30_000);
  });

  it("LOCKOUT_DURATIONS_MS[1] is 5 minutes", () => {
    expect(LOCKOUT_DURATIONS_MS[1]).toBe(300_000);
  });

  it("LOCKOUT_DURATIONS_MS[2] is 30 minutes", () => {
    expect(LOCKOUT_DURATIONS_MS[2]).toBe(1_800_000);
  });
});

// ---------------------------------------------------------------------------
// SQLite pragmas
// ---------------------------------------------------------------------------

describe("SQLite pragmas", () => {
  it("journal_mode is WAL", () => {
    expect(SQLITE_PRAGMAS.journal_mode).toBe("WAL");
  });

  it("busy_timeout is 5000", () => {
    expect(SQLITE_PRAGMAS.busy_timeout).toBe(5_000);
  });

  it("foreign_keys is ON", () => {
    expect(SQLITE_PRAGMAS.foreign_keys).toBe("ON");
  });

  it("synchronous is FULL", () => {
    expect(SQLITE_PRAGMAS.synchronous).toBe("FULL");
  });
});

// ---------------------------------------------------------------------------
// Vault defaults
// ---------------------------------------------------------------------------

describe("vault defaults", () => {
  it("VAULT_VERSION is 1.5.0 and the floor equals it (fresh-init floor)", () => {
    expect(VAULT_VERSION).toBe("1.5.0");
    expect(VAULT_VERSION_FLOOR).toBe("1.5.0");
  });

  it("VAULT_AUDIT_ENABLED is true", () => {
    expect(VAULT_AUDIT_ENABLED).toBe(true);
  });

  it("DEFAULT_HTTP_TIMEOUT_MS is 30 seconds", () => {
    expect(DEFAULT_HTTP_TIMEOUT_MS).toBe(30_000);
  });

  it("REST_USE_CLIENT_TIMEOUT_MS is 31 minutes — the docker budget's 30 and one for the route", () => {
    expect(REST_USE_CLIENT_TIMEOUT_MS).toBe(1_860_000);
  });

  it("REST_CONNECT_TIMEOUT_MS is 10 seconds — undici's connect bound, which fetch applies", () => {
    expect(REST_CONNECT_TIMEOUT_MS).toBe(10_000);
  });

  it("MAX_HTTP_RESPONSE_BYTES is 4 MiB", () => {
    expect(MAX_HTTP_RESPONSE_BYTES).toBe(4 * 1024 * 1024);
  });

  it("MAX_UNIX_SOCKET_PATH_BYTES is 107 — sun_path's 108 bytes less the NUL", () => {
    expect(MAX_UNIX_SOCKET_PATH_BYTES).toBe(107);
  });

  it("MAX_UNIX_SOCKET_PATH_BYTES_DARWIN is 103 — darwin's sun_path's 104 bytes less the NUL", () => {
    expect(MAX_UNIX_SOCKET_PATH_BYTES_DARWIN).toBe(103);
  });

  it("MAX_NAME_LENGTH is 255", () => {
    expect(MAX_NAME_LENGTH).toBe(255);
  });

  it.each([
    ["DEFAULT_DB_TIMEOUT_MS", 30_000, DEFAULT_DB_TIMEOUT_MS],
    ["DEFAULT_GIT_TIMEOUT_MS", 120_000, DEFAULT_GIT_TIMEOUT_MS],
    ["DEFAULT_PROCESS_TIMEOUT_MS", 30_000, DEFAULT_PROCESS_TIMEOUT_MS],
    ["MAX_PROCESS_OUTPUT_BYTES", 1_048_576, MAX_PROCESS_OUTPUT_BYTES],
  ] as const)("%s is %i", (_name, expected, value) => {
    expect(value).toBe(expected);
  });

  it("the bootstrap's budget stays under the session's idle window and over its connection bound", () => {
    expect(SSH_BOOTSTRAP_TIMEOUT_MS).toBe(120_000);
    expect(SSH_BOOTSTRAP_CONNECT_TIMEOUT_SEC).toBe(15);
    expect(SSH_BOOTSTRAP_CONNECT_TIMEOUT_SEC * 1_000).toBeLessThan(SSH_BOOTSTRAP_TIMEOUT_MS);
    expect(SSH_BOOTSTRAP_TIMEOUT_MS + SESSION_SLIDE_INTERVAL_MS).toBeLessThan(
      DEFAULT_SESSION_TTL_MS,
    );
  });

  it("the render's caps and budgets", () => {
    expect({
      MAX_RENDER_ENTRIES,
      MAX_RENDER_TEMPLATE_BYTES,
      MAX_RENDER_SLOT_OCCURRENCES,
      MAX_RENDER_APPROVALS,
      MAX_RENDER_HOST_KEYS,
      MAX_RENDER_VALUE_BYTES,
      MAX_RENDER_PATH_BYTES,
      MAX_RENDER_PATH_SEGMENT_BYTES,
      RENDER_SLOT_LIMIT_PER_MINUTE,
      RENDER_CONNECT_TIMEOUT_SEC,
    }).toEqual({
      MAX_RENDER_ENTRIES: 16,
      MAX_RENDER_TEMPLATE_BYTES: 16_384,
      MAX_RENDER_SLOT_OCCURRENCES: 16,
      MAX_RENDER_APPROVALS: 32,
      MAX_RENDER_HOST_KEYS: 8,
      MAX_RENDER_VALUE_BYTES: 65_536,
      MAX_RENDER_PATH_BYTES: 4096,
      MAX_RENDER_PATH_SEGMENT_BYTES: 200,
      RENDER_SLOT_LIMIT_PER_MINUTE: 120,
      RENDER_CONNECT_TIMEOUT_SEC: 15,
    });
    expect(MAX_RENDER_TEMPLATE_BYTES + MAX_RENDER_SLOT_OCCURRENCES * MAX_RENDER_VALUE_BYTES).toBe(
      1_064_960,
    );
    expect(RENDER_CONNECT_TIMEOUT_SEC * 1_000).toBeLessThan(300_000);
  });
});

// ---------------------------------------------------------------------------
// Output sanitization
// ---------------------------------------------------------------------------

describe("output sanitization constants", () => {
  it("MIN_REDACTABLE_FRAGMENT is 3", () => {
    expect(MIN_REDACTABLE_FRAGMENT).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// Certificate keys and post-quantum TLS
// ---------------------------------------------------------------------------

describe("certificate key choices", () => {
  it("the algorithms, sizes, curves and parameter sets offered", () => {
    expect(CERT_KEY_ALGORITHMS).toEqual(["rsa", "ec", "ml-dsa"]);
    expect(CERT_RSA_BITS).toEqual([2048, 3072, 4096]);
    expect(CERT_EC_CURVES).toEqual(["P-256", "P-384"]);
    expect(CERT_ML_DSA_SETS).toEqual([44, 65, 87]);
  });

  it("the cap of a private key's text and of a certificate_pem is 256 KiB", () => {
    expect(MAX_PEM_TEXT_BYTES).toBe(262_144);
  });

  it("the default is EC P-384, with RSA 3072 and ML-DSA-65 where that algorithm is named", () => {
    expect(DEFAULT_CERT_KEY).toEqual({
      algorithm: "ec",
      bits: 3072,
      curve: "P-384",
      parameterSet: 65,
    });
  });
});

describe("the Harpoc CA", () => {
  it("one without name constraints lasts at most 30 days", () => {
    expect(MAX_UNCONSTRAINED_CA_DAYS).toBe(30);
  });
});

describe("post-quantum TLS", () => {
  it("the post-quantum TLS pair", () => {
    expect(PQ_TLS_GROUPS).toBe("X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768");
    expect(PQ_TLS_MIN_VERSION).toBe("TLSv1.3");
  });

  it("isPqTlsGroup holds for each name of PQ_TLS_GROUPS and for nothing else", () => {
    for (const name of ["X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"]) {
      expect(isPqTlsGroup(name), name).toBe(true);
    }
    for (const other of ["X25519", "x25519mlkem768", "", undefined, PQ_TLS_GROUPS]) {
      expect(isPqTlsGroup(other), String(other)).toBe(false);
    }
  });

  it("TLS_GROUP_NAME_PATTERN takes a plain word of 1 to 64 letters, digits, _ and -, and nothing else", () => {
    const names = [...PQ_TLS_GROUPS.split(":"), "X25519", "prime256v1", "SM2_a-b", "9"];
    for (const name of [...names, "g".repeat(64)]) {
      expect(TLS_GROUP_NAME_PATTERN.test(name), name).toBe(true);
    }
    const others = ["", "X25519 MLKEM768", " X25519", "X25519\n", "a.b", "é", PQ_TLS_GROUPS];
    for (const other of [...others, "g".repeat(65)]) {
      expect(TLS_GROUP_NAME_PATTERN.test(other), other).toBe(false);
    }
    expect(TLS_GROUP_NAME_PATTERN.flags).toBe("");
  });
});

// ---------------------------------------------------------------------------
// MCP proxy
// ---------------------------------------------------------------------------

describe("MCP stderr caps", () => {
  it("the crash tail is 2 048 code units and the wrapper-failure line 512", () => {
    expect(MAX_MCP_CRASH_STDERR_TAIL_CHARS).toBe(2_048);
    expect(MAX_MCP_WRAPPER_FAILURE_CHARS).toBe(512);
  });

  it("chain: wrapper-failure line ≤ crash tail ≤ stderr ring — both are cut from the ring's text, the line the tightest", () => {
    expect(MAX_MCP_WRAPPER_FAILURE_CHARS).toBeLessThanOrEqual(MAX_MCP_CRASH_STDERR_TAIL_CHARS);
    expect(MAX_MCP_CRASH_STDERR_TAIL_CHARS).toBeLessThanOrEqual(MAX_MCP_STDERR_BYTES);
  });
});

/**
 * The product version is one constant and fifteen manifests. A bump that
 * misses one, or a manifest bumped without the constant, fails here — so
 * the MCP serverInfo, GET /health and the version before the `+` of
 * `harpoc --version` (`<HARPOC_VERSION>+<build>`) can never disagree with the
 * package they ship in.
 */
describe("HARPOC_VERSION", () => {
  const packagesDir = fileURLToPath(new URL("../../", import.meta.url));
  const manifests = [
    join(packagesDir, "..", "package.json"),
    ...readdirSync(packagesDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => join(packagesDir, entry.name, "package.json")),
  ];

  it("is a dotted decimal", () => {
    expect(HARPOC_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("covers the root and all fourteen packages", () => {
    expect(manifests).toHaveLength(15);
  });

  it.each(manifests)("%s carries the product version", (manifest) => {
    const pkg = JSON.parse(readFileSync(manifest, "utf8")) as {
      name: string;
      version: string;
    };
    expect(pkg.version).toBe(HARPOC_VERSION);
  });
});
