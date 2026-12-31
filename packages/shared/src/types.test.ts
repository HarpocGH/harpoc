import { describe, expect, it } from "vitest";

import {
  ActionType,
  AuditEventType,
  DatabaseEngine,
  FollowRedirects,
  GitOperation,
  InjectionType,
  OAuthGrantType,
  OAuthProviderPreset,
  Permission,
  PrincipalType,
  ResponseMode,
  SecretStatus,
  SecretType,
  TokenPrincipalType,
  VaultState,
} from "./types.js";
import { ErrorCode } from "./errors.js";

// ---------------------------------------------------------------------------
// Enum member counts — regression gates for downstream switch/Zod schemas
// ---------------------------------------------------------------------------

describe("enum member counts", () => {
  it("SecretType has 3 members", () => {
    expect(Object.values(SecretType)).toHaveLength(3);
  });

  it("SecretStatus has 4 members", () => {
    expect(Object.values(SecretStatus)).toHaveLength(4);
  });

  it("Permission has 7 members", () => {
    expect(Object.values(Permission)).toHaveLength(7);
  });

  it("AuditEventType has 42 members", () => {
    expect(Object.values(AuditEventType)).toHaveLength(42);
  });

  it("PrincipalType has 4 members", () => {
    expect(Object.values(PrincipalType)).toHaveLength(4);
  });

  it("InjectionType has 4 members", () => {
    expect(Object.values(InjectionType)).toHaveLength(4);
  });

  it("FollowRedirects has 3 members", () => {
    expect(Object.values(FollowRedirects)).toHaveLength(3);
  });

  it("ResponseMode has 3 members", () => {
    expect(Object.values(ResponseMode)).toHaveLength(3);
  });

  it("ActionType has 11 members", () => {
    expect(Object.values(ActionType)).toHaveLength(11);
  });

  it("DatabaseEngine has 4 members", () => {
    expect(Object.values(DatabaseEngine)).toHaveLength(4);
  });

  it("VaultState has 2 members", () => {
    expect(Object.values(VaultState)).toHaveLength(2);
  });

  it("OAuthGrantType has 3 members", () => {
    expect(Object.values(OAuthGrantType)).toHaveLength(3);
  });

  it("OAuthProviderPreset has 5 members", () => {
    expect(Object.values(OAuthProviderPreset)).toHaveLength(5);
  });

  it("ErrorCode has 140 members", () => {
    // Filter out reverse mappings (numeric keys) from TypeScript enum
    const members = Object.values(ErrorCode).filter((v) => typeof v === "string");
    expect(members).toHaveLength(140);
  });

  it("TokenPrincipalType has 3 members and excludes project", () => {
    expect(Object.values(TokenPrincipalType)).toHaveLength(3);
    expect(Object.values(TokenPrincipalType)).not.toContain("project");
  });
});

// ---------------------------------------------------------------------------
// Critical enum values — verify specific values for the 3 most important enums
// ---------------------------------------------------------------------------

describe("SecretType values", () => {
  it("API_KEY is 'api_key'", () => {
    expect(SecretType.API_KEY).toBe("api_key");
  });

  it("OAUTH_TOKEN is 'oauth_token'", () => {
    expect(SecretType.OAUTH_TOKEN).toBe("oauth_token");
  });

  it("CERTIFICATE is 'certificate'", () => {
    expect(SecretType.CERTIFICATE).toBe("certificate");
  });
});

describe("Permission values", () => {
  it.each([
    ["LIST", "list"],
    ["READ", "read"],
    ["USE", "use"],
    ["CREATE", "create"],
    ["ROTATE", "rotate"],
    ["REVOKE", "revoke"],
    ["ADMIN", "admin"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(Permission[key]).toBe(value);
  });
});

describe("SecretStatus values", () => {
  it.each([
    ["ACTIVE", "active"],
    ["PENDING", "pending"],
    ["EXPIRED", "expired"],
    ["REVOKED", "revoked"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(SecretStatus[key]).toBe(value);
  });
});

describe("InjectionType values", () => {
  it.each([
    ["HEADER", "header"],
    ["QUERY", "query"],
    ["BASIC_AUTH", "basic_auth"],
    ["BEARER", "bearer"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(InjectionType[key]).toBe(value);
  });
});

describe("ActionType values", () => {
  it.each([
    ["HTTP", "http"],
    ["PROCESS", "process"],
    ["MCP", "mcp"],
    ["DATABASE", "database"],
    ["GIT", "git"],
    ["SSH", "ssh"],
    ["SMTP", "smtp"],
    ["IMAP", "imap"],
    ["WEBSOCKET", "websocket"],
    ["SFTP", "sftp"],
    ["DOCKER_REGISTRY", "docker_registry"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(ActionType[key]).toBe(value);
  });
});

describe("DatabaseEngine values", () => {
  it.each([
    ["POSTGRESQL", "postgresql"],
    ["MYSQL", "mysql"],
    ["REDIS", "redis"],
    ["MONGODB", "mongodb"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(DatabaseEngine[key]).toBe(value);
  });
});

describe("GitOperation values", () => {
  it("has the five git subcommands, in order", () => {
    expect(Object.values(GitOperation)).toEqual(["clone", "pull", "push", "fetch", "ls-remote"]);
  });

  it.each([
    ["FETCH", "fetch"],
    ["LS_REMOTE", "ls-remote"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(GitOperation[key]).toBe(value);
  });
});

describe("OAuthGrantType values", () => {
  it.each([
    ["AUTHORIZATION_CODE", "authorization_code"],
    ["CLIENT_CREDENTIALS", "client_credentials"],
    ["DEVICE_CODE", "device_code"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(OAuthGrantType[key]).toBe(value);
  });
});

describe("OAuthProviderPreset values", () => {
  it.each([
    ["GITHUB", "github"],
    ["GOOGLE", "google"],
    ["MICROSOFT", "microsoft"],
    ["SLACK", "slack"],
    ["CUSTOM", "custom"],
  ] as const)("%s is '%s'", (key, value) => {
    expect(OAuthProviderPreset[key]).toBe(value);
  });
});

describe("AuditEventType agent governance values (v1.4)", () => {
  it("AuditEventType carries the five agent events", () => {
    expect(AuditEventType.AGENT_REGISTER).toBe("agent.register");
    expect(AuditEventType.AGENT_UPDATE).toBe("agent.update");
    expect(AuditEventType.AGENT_ACTIVATE).toBe("agent.activate");
    expect(AuditEventType.AGENT_DEACTIVATE).toBe("agent.deactivate");
    expect(AuditEventType.AGENT_DELETE).toBe("agent.delete");
  });
});

describe("ErrorCode deployment model B values (REST mode and session mode)", () => {
  it("ErrorCode carries the REST-mode refusal and the reserved session-mode conflict", () => {
    expect(ErrorCode.REST_MODE_UNSUPPORTED).toBe("REST_MODE_UNSUPPORTED");
    expect(ErrorCode.SESSION_MODE_CONFLICT).toBe("SESSION_MODE_CONFLICT");
  });
});

describe("ErrorCode deployment model B values (egress proxy placeholder and upstream)", () => {
  it("ErrorCode carries the egress proxy's placeholder refusal and upstream failure", () => {
    expect(ErrorCode.PROXY_PLACEHOLDER_DENIED).toBe("PROXY_PLACEHOLDER_DENIED");
    expect(ErrorCode.PROXY_UPSTREAM_FAILED).toBe("PROXY_UPSTREAM_FAILED");
  });
});

describe("ErrorCode deployment model B values (agent socket)", () => {
  it("ErrorCode carries the agent socket's unbound-signature refusal", () => {
    expect(ErrorCode.SSH_AGENT_UNBOUND).toBe("SSH_AGENT_UNBOUND");
  });
});

describe("AuditEventType deployment model B values", () => {
  it("AuditEventType carries the unlock-key slot's enrol and revoke events", () => {
    expect(AuditEventType.VAULT_UNLOCK_KEY_ENROLL).toBe("vault.unlock_key.enroll");
    expect(AuditEventType.VAULT_UNLOCK_KEY_REVOKE).toBe("vault.unlock_key.revoke");
  });
});

describe("AuditEventType backup values", () => {
  it("AuditEventType carries the vault's backup event", () => {
    expect(AuditEventType.VAULT_BACKUP).toBe("vault.backup");
  });
});

describe("ErrorCode deployment model B values (unlock-key slot)", () => {
  it("ErrorCode carries the unlock-key slot's four refusals", () => {
    expect(ErrorCode.INVALID_UNLOCK_KEY).toBe("INVALID_UNLOCK_KEY");
    expect(ErrorCode.UNLOCK_KEY_NOT_ENROLLED).toBe("UNLOCK_KEY_NOT_ENROLLED");
    expect(ErrorCode.UNLOCK_KEY_SOURCE_UNSAFE).toBe("UNLOCK_KEY_SOURCE_UNSAFE");
    expect(ErrorCode.UNLOCK_KEY_PASSWORD_REQUIRED).toBe("UNLOCK_KEY_PASSWORD_REQUIRED");
  });
});

describe("ErrorCode deployment model B values (proxy CONNECT)", () => {
  it("ErrorCode carries the CONNECT refusal of a host outside the Harpoc CA", () => {
    expect(ErrorCode.PROXY_CONNECT_DENIED).toBe("PROXY_CONNECT_DENIED");
  });
});

describe("ErrorCode deployment model B values (proxy pass)", () => {
  it("ErrorCode carries the refusal of a request without a placeholder to a host the caller's spec denies", () => {
    expect(ErrorCode.PROXY_PASS_DENIED).toBe("PROXY_PASS_DENIED");
  });
});

describe("ErrorCode deployment model B values (proxy hang-up)", () => {
  it("ErrorCode carries the client's hang-up ahead of its response's head", () => {
    expect(ErrorCode.PROXY_CLIENT_DISCONNECTED).toBe("PROXY_CLIENT_DISCONNECTED");
  });
});

describe("AuditEventType audit completeness values", () => {
  it("AuditEventType carries the vault's read event", () => {
    expect(AuditEventType.VAULT_READ).toBe("vault.read");
  });
});

describe("AuditEventType egress proxy values", () => {
  it("AuditEventType carries the proxy's pass event", () => {
    expect(AuditEventType.PROXY_PASS).toBe("proxy.pass");
  });

  it("AuditEventType carries the check of a proxied use", () => {
    expect(AuditEventType.SECRET_CHECK).toBe("secret.check");
  });
});
