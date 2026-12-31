import { describe, expect, it } from "vitest";

import { ErrorCode, VaultError, isErrorCode, recordOf } from "./errors.js";
import type { PqKeyExchangeRefusal } from "./errors.js";
import { ENCRYPTED_KEY_IMPORT_REFUSAL } from "./pem.js";

describe("VaultError", () => {
  it("is an instance of Error", () => {
    const err = new VaultError(ErrorCode.INTERNAL_ERROR, "test");
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(VaultError);
  });

  it("preserves code, message, and statusCode", () => {
    const err = new VaultError(ErrorCode.SECRET_NOT_FOUND, "gone");
    expect(err.code).toBe(ErrorCode.SECRET_NOT_FOUND);
    expect(err.message).toBe("gone");
    expect(err.statusCode).toBe(404);
    expect(err.name).toBe("VaultError");
  });

  it("preserves details", () => {
    const details = { key: "value" };
    const err = new VaultError(ErrorCode.INTERNAL_ERROR, "oops", details);
    expect(err.details).toEqual({ key: "value" });
  });

  it("has undefined details when not provided", () => {
    const err = new VaultError(ErrorCode.INTERNAL_ERROR, "oops");
    expect(err.details).toBeUndefined();
  });
});

const STATUS_CASES = [
  // Vault state
  [ErrorCode.VAULT_LOCKED, 423],
  [ErrorCode.VAULT_NOT_FOUND, 404],
  [ErrorCode.VAULT_ALREADY_EXISTS, 409],
  [ErrorCode.VAULT_CORRUPTED, 500],
  // Auth
  [ErrorCode.INVALID_PASSWORD, 401],
  [ErrorCode.INVALID_TOKEN, 401],
  [ErrorCode.TOKEN_EXPIRED, 401],
  [ErrorCode.TOKEN_REVOKED, 401],
  [ErrorCode.TOKEN_REQUIRED, 401],
  [ErrorCode.ACCESS_DENIED, 403],
  [ErrorCode.LOCKOUT_ACTIVE, 429],
  // Secrets
  [ErrorCode.SECRET_NOT_FOUND, 404],
  [ErrorCode.AMBIGUOUS_HANDLE, 409],
  [ErrorCode.DUPLICATE_SECRET, 409],
  [ErrorCode.SECRET_EXPIRED, 410],
  [ErrorCode.SECRET_REVOKED, 410],
  [ErrorCode.INVALID_SECRET_TYPE, 400],
  [ErrorCode.SECRET_VALUE_REQUIRED, 400],
  // HTTP injection
  [ErrorCode.URL_INVALID, 400],
  [ErrorCode.URL_HTTPS_REQUIRED, 400],
  [ErrorCode.SSRF_BLOCKED, 403],
  [ErrorCode.TLS_ERROR, 502],
  [ErrorCode.DNS_RESOLUTION_FAILED, 502],
  [ErrorCode.CONNECTION_REFUSED, 502],
  [ErrorCode.TIMEOUT, 504],
  [ErrorCode.REDIRECT_POLICY_VIOLATION, 502],
  [ErrorCode.INVALID_INJECTION_CONFIG, 400],
  [ErrorCode.URL_NOT_ALLOWED, 403],
  [ErrorCode.RESPONSE_MODE_NOT_ALLOWED, 403],
  [ErrorCode.RESPONSE_TOO_LARGE, 502],
  [ErrorCode.RESPONSE_INCOMPLETE, 502],
  // Process execution
  [ErrorCode.COMMAND_NOT_ALLOWED, 403],
  [ErrorCode.PROCESS_SPAWN_FAILED, 500],
  [ErrorCode.PROCESS_TIMEOUT, 504],
  [ErrorCode.PROCESS_OUTPUT_LIMIT, 413],
  [ErrorCode.INVALID_PROCESS_CONFIG, 400],
  [ErrorCode.INTERPRETER_NOT_ACKNOWLEDGED, 400],
  [ErrorCode.NETWORK_ISOLATION_UNAVAILABLE, 501],
  [ErrorCode.FS_ISOLATION_UNAVAILABLE, 501],
  [ErrorCode.STRICT_TREE_EXIT_UNAVAILABLE, 501],
  // MCP proxy
  [ErrorCode.MCP_SERVER_NOT_CONFIGURED, 400],
  [ErrorCode.MCP_SERVER_MISMATCH, 400],
  [ErrorCode.MCP_CONNECT_FAILED, 502],
  [ErrorCode.MCP_SERVER_CRASHED, 502],
  [ErrorCode.MCP_PROTOCOL_ERROR, 502],
  [ErrorCode.MCP_TIMEOUT, 504],
  // Database / Git / SSH contexts
  [ErrorCode.HOST_NOT_ALLOWED, 403],
  [ErrorCode.DB_CONNECTION_FAILED, 502],
  [ErrorCode.DB_QUERY_FAILED, 400],
  [ErrorCode.DB_TLS_REQUIRED, 400],
  [ErrorCode.UNSUPPORTED_DB_ENGINE, 400],
  [ErrorCode.INVALID_DATABASE_CONFIG, 400],
  [ErrorCode.SSH_CONNECT_FAILED, 502],
  [ErrorCode.SSH_HOST_KEY_MISMATCH, 502],
  [ErrorCode.SSH_AGENT_FAILED, 500],
  [ErrorCode.SSH_NOT_CONFIGURED, 400],
  [ErrorCode.INVALID_SSH_CONFIG, 400],
  [ErrorCode.SSH_CLIENT_UNSUPPORTED, 501],
  [ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED, 403],
  [ErrorCode.SSH_PASSWORD_NOT_OFFERED, 502],
  [ErrorCode.SSH_PASSWORD_REFUSED, 502],
  [ErrorCode.SSH_BOOTSTRAP_STEP_FAILED, 502],
  [ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED, 502],
  [ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT, 409],
  [ErrorCode.GIT_OPERATION_FAILED, 502],
  [ErrorCode.GIT_UNSUPPORTED_TRANSPORT, 400],
  [ErrorCode.INVALID_GIT_CONFIG, 400],
  [ErrorCode.KEY_PASSPHRASE_INVALID, 400],
  [ErrorCode.ENCRYPTED_KEY_UNSUPPORTED, 400],
  [ErrorCode.KEY_BUNDLE_UNSUPPORTED, 400],
  [ErrorCode.DEDICATED_CONTEXT_REQUIRED, 403],
  // Validation
  [ErrorCode.WEAK_PASSWORD, 400],
  [ErrorCode.INVALID_INPUT, 400],
  [ErrorCode.INVALID_HANDLE, 400],
  [ErrorCode.INVALID_PROJECT_NAME, 400],
  [ErrorCode.INVALID_SECRET_NAME, 400],
  [ErrorCode.SCHEMA_VALIDATION_ERROR, 400],
  // Policy
  [ErrorCode.POLICY_NOT_FOUND, 404],
  [ErrorCode.POLICY_CONFLICT, 409],
  [ErrorCode.PRINCIPAL_NOT_FOUND, 404],
  // OAuth
  [ErrorCode.OAUTH_FLOW_FAILED, 502],
  [ErrorCode.OAUTH_CALLBACK_TIMEOUT, 504],
  [ErrorCode.OAUTH_INVALID_STATE, 400],
  [ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED, 502],
  [ErrorCode.OAUTH_REFRESH_FAILED, 502],
  [ErrorCode.OAUTH_PROVIDER_NOT_FOUND, 404],
  [ErrorCode.OAUTH_NOT_CONFIGURED, 400],
  // Certificates
  [ErrorCode.CERT_INVALID, 400],
  [ErrorCode.CERT_EXPIRED, 410],
  [ErrorCode.CERT_PRIVATE_KEY_MISMATCH, 400],
  [ErrorCode.CERT_ACME_FAILED, 502],
  [ErrorCode.CERT_CSR_FAILED, 500],
  [ErrorCode.CERT_NOT_CONFIGURED, 400],
  [ErrorCode.CERT_VALUE_UNSUPPORTED, 400],
  // Email / WebSocket / SFTP / Docker contexts (v1.3)
  [ErrorCode.RECIPIENT_NOT_ALLOWED, 403],
  [ErrorCode.ATTACHMENT_POLICY_REQUIRED, 403],
  [ErrorCode.ATTACHMENT_REJECTED, 400],
  [ErrorCode.IMAP_MUTATION_NOT_ALLOWED, 403],
  [ErrorCode.SMTP_STARTTLS_UNAVAILABLE, 502],
  [ErrorCode.SMTP_DELIVERY_FAILED, 502],
  [ErrorCode.IMAP_OPERATION_FAILED, 502],
  [ErrorCode.WEBSOCKET_CONNECT_FAILED, 502],
  [ErrorCode.SFTP_OPERATION_FAILED, 502],
  [ErrorCode.RENDER_ENTRY_NOT_FOUND, 404],
  [ErrorCode.RENDER_IN_FLIGHT, 409],
  [ErrorCode.RENDER_SLOT_REFUSED, 403],
  [ErrorCode.RENDER_SLOT_UNSUPPORTED, 400],
  [ErrorCode.RENDER_NOT_APPROVED, 403],
  [ErrorCode.RENDER_VALUE_UNSUPPORTED, 400],
  [ErrorCode.RENDER_ONLY_KEY, 403],
  [ErrorCode.RENDER_FAILED, 502],
  [ErrorCode.LOCAL_PATH_NOT_ALLOWED, 403],
  [ErrorCode.DOCKER_OPERATION_FAILED, 502],
  // Agent governance (v1.4)
  [ErrorCode.AGENT_NOT_FOUND, 404],
  [ErrorCode.AGENT_INACTIVE, 403],
  [ErrorCode.AGENT_EXISTS, 409],
  // Optional dependencies
  [ErrorCode.MISSING_DEPENDENCY, 501],
  // Rate limiting
  [ErrorCode.RATE_LIMIT_EXCEEDED, 429],
  // Listener host allowlist
  [ErrorCode.MISDIRECTED_REQUEST, 421],
  // Post-quantum key exchange
  [ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, 502],
  // Deployment model B
  [ErrorCode.REST_MODE_UNSUPPORTED, 501],
  [ErrorCode.SESSION_MODE_CONFLICT, 400],
  [ErrorCode.PROXY_PLACEHOLDER_DENIED, 403],
  [ErrorCode.PROXY_UPSTREAM_FAILED, 502],
  [ErrorCode.SSH_AGENT_UNBOUND, 403],
  [ErrorCode.INVALID_UNLOCK_KEY, 401],
  [ErrorCode.UNLOCK_KEY_NOT_ENROLLED, 400],
  [ErrorCode.UNLOCK_KEY_SOURCE_UNSAFE, 400],
  [ErrorCode.UNLOCK_KEY_PASSWORD_REQUIRED, 403],
  [ErrorCode.PROXY_CONNECT_DENIED, 403],
  [ErrorCode.PROXY_PEER_LOOKUP_FAILED, 503],
  [ErrorCode.PROXY_PASS_DENIED, 403],
  [ErrorCode.PROXY_CLIENT_DISCONNECTED, 400],
  // System
  [ErrorCode.INTERNAL_ERROR, 500],
  [ErrorCode.DATABASE_ERROR, 500],
  [ErrorCode.ENCRYPTION_ERROR, 500],
  [ErrorCode.KEY_DERIVATION_ERROR, 500],
  [ErrorCode.FILE_IO_ERROR, 500],
  [ErrorCode.SESSION_FILE_ERROR, 500],
  [ErrorCode.SESSION_KEYSTORE_UNAVAILABLE, 501],
] as const;

describe("HTTP status mapping", () => {
  it.each(STATUS_CASES)("%s → %d", (code, expected) => {
    const err = new VaultError(code, "test");
    expect(err.statusCode).toBe(expected);
  });

  it("the status table covers every ErrorCode member", () => {
    const tabled = new Set<string>(STATUS_CASES.map(([code]) => code));
    const missing = Object.values(ErrorCode).filter((code) => !tabled.has(code));
    expect(missing).toEqual([]);
  });

  it("STATUS_MAP has a row for every ErrorCode member", () => {
    for (const code of Object.values(ErrorCode)) {
      expect(new VaultError(code, "x").statusCode, code).toBeTypeOf("number");
    }
  });

  it("maps RESPONSE_TOO_LARGE to 502 and names the origin only", () => {
    const err = VaultError.responseTooLarge("https://api.example.com", 4_194_304);
    expect(err.code).toBe(ErrorCode.RESPONSE_TOO_LARGE);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe(
      "Response body from https://api.example.com exceeds the 4194304-byte limit",
    );
  });
});

describe("isErrorCode", () => {
  it("holds for every ErrorCode value and for nothing else", () => {
    for (const code of Object.values(ErrorCode)) {
      expect(isErrorCode(code), code).toBe(true);
    }
    expect([isErrorCode("NOPE"), isErrorCode(1), isErrorCode(null)]).toEqual([false, false, false]);
  });
});

describe("factory methods", () => {
  it("vaultLocked()", () => {
    const err = VaultError.vaultLocked();
    expect(err.code).toBe(ErrorCode.VAULT_LOCKED);
    expect(err.statusCode).toBe(423);
  });

  it("secretNotFound() without handle", () => {
    const err = VaultError.secretNotFound();
    expect(err.code).toBe(ErrorCode.SECRET_NOT_FOUND);
    expect(err.message).toBe("Secret not found");
  });

  it("secretNotFound() with handle", () => {
    const err = VaultError.secretNotFound("secret://my-key");
    expect(err.message).toBe("Secret not found: secret://my-key");
  });

  it("accessDenied() with detail", () => {
    const err = VaultError.accessDenied("no use permission");
    expect(err.code).toBe(ErrorCode.ACCESS_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("Access denied: no use permission");
  });

  it("invalidInput()", () => {
    const err = VaultError.invalidInput("bad data");
    expect(err.code).toBe(ErrorCode.INVALID_INPUT);
    expect(err.statusCode).toBe(400);
  });

  it("invalidHandle()", () => {
    const err = VaultError.invalidHandle("nope");
    expect(err.code).toBe(ErrorCode.INVALID_HANDLE);
    expect(err.message).toBe("Invalid handle: nope");
  });

  it("lockoutActive() includes retry_after_ms", () => {
    const err = VaultError.lockoutActive(30_000);
    expect(err.code).toBe(ErrorCode.LOCKOUT_ACTIVE);
    expect(err.details).toEqual({ retry_after_ms: 30_000 });
  });

  it("duplicateSecret()", () => {
    const err = VaultError.duplicateSecret("my-key");
    expect(err.code).toBe(ErrorCode.DUPLICATE_SECRET);
    expect(err.statusCode).toBe(409);
  });

  it("vaultNotFound()", () => {
    const err = VaultError.vaultNotFound();
    expect(err.code).toBe(ErrorCode.VAULT_NOT_FOUND);
    expect(err.statusCode).toBe(404);
    expect(err.message).toBe("Vault not found");
  });

  it("vaultAlreadyExists()", () => {
    const err = VaultError.vaultAlreadyExists();
    expect(err.code).toBe(ErrorCode.VAULT_ALREADY_EXISTS);
    expect(err.statusCode).toBe(409);
    expect(err.message).toBe("A vault already exists at this location; use unlock instead");
  });

  it("invalidPassword()", () => {
    const err = VaultError.invalidPassword();
    expect(err.code).toBe(ErrorCode.INVALID_PASSWORD);
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe("Invalid password");
  });

  it("schemaValidation()", () => {
    const err = VaultError.schemaValidation("field X is required");
    expect(err.code).toBe(ErrorCode.SCHEMA_VALIDATION_ERROR);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("field X is required");
  });

  it("internalError()", () => {
    const err = VaultError.internalError("unexpected failure");
    expect(err.code).toBe(ErrorCode.INTERNAL_ERROR);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("unexpected failure");
  });

  it("accessDenied() without argument", () => {
    const err = VaultError.accessDenied();
    expect(err.code).toBe(ErrorCode.ACCESS_DENIED);
    expect(err.message).toBe("Access denied");
  });

  it("vaultCorrupted() without detail", () => {
    const err = VaultError.vaultCorrupted();
    expect(err.code).toBe(ErrorCode.VAULT_CORRUPTED);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("Vault corrupted");
  });

  it("vaultCorrupted() with detail", () => {
    const err = VaultError.vaultCorrupted("bad header checksum");
    expect(err.code).toBe(ErrorCode.VAULT_CORRUPTED);
    expect(err.message).toBe("Vault corrupted: bad header checksum");
  });

  it("encryptionError() without detail", () => {
    const err = VaultError.encryptionError();
    expect(err.code).toBe(ErrorCode.ENCRYPTION_ERROR);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("Encryption error");
  });

  it("encryptionError() with detail", () => {
    const err = VaultError.encryptionError("GCM tag mismatch");
    expect(err.message).toBe("Encryption error: GCM tag mismatch");
  });

  it("databaseError() without detail", () => {
    const err = VaultError.databaseError();
    expect(err.code).toBe(ErrorCode.DATABASE_ERROR);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("Database error");
  });

  it("databaseError() with detail", () => {
    const err = VaultError.databaseError("table locked");
    expect(err.message).toBe("Database error: table locked");
  });

  it("secretExpired() without handle", () => {
    const err = VaultError.secretExpired();
    expect(err.code).toBe(ErrorCode.SECRET_EXPIRED);
    expect(err.statusCode).toBe(410);
    expect(err.message).toBe("Secret expired");
  });

  it("secretExpired() with handle", () => {
    const err = VaultError.secretExpired("secret://my-key");
    expect(err.message).toBe("Secret expired: secret://my-key");
  });

  it("secretRevoked() without handle", () => {
    const err = VaultError.secretRevoked();
    expect(err.code).toBe(ErrorCode.SECRET_REVOKED);
    expect(err.statusCode).toBe(410);
    expect(err.message).toBe("Secret revoked");
  });

  it("secretRevoked() with handle", () => {
    const err = VaultError.secretRevoked("secret://old-key");
    expect(err.message).toBe("Secret revoked: secret://old-key");
  });

  it("tokenExpired()", () => {
    const err = VaultError.tokenExpired();
    expect(err.code).toBe(ErrorCode.TOKEN_EXPIRED);
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe("Token expired");
  });

  it("tokenRevoked()", () => {
    const err = VaultError.tokenRevoked();
    expect(err.code).toBe(ErrorCode.TOKEN_REVOKED);
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe("Token revoked");
  });

  it("tokenRequired() names both recovery paths", () => {
    const err = VaultError.tokenRequired();
    expect(err.code).toBe(ErrorCode.TOKEN_REQUIRED);
    expect(err.statusCode).toBe(401);
    expect(err.message).toContain("harpoc auth token");
    expect(err.message).toContain("HARPOC_TOKEN");
    expect(err.message).toContain("--allow-tokenless");
    expect(err.message).toContain("--token-file <path>");
    expect(err.message).not.toContain("(or --token)");
  });

  it("sessionFileError() without detail", () => {
    const err = VaultError.sessionFileError();
    expect(err.code).toBe(ErrorCode.SESSION_FILE_ERROR);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("Session file error");
  });

  it("sessionFileError() with detail", () => {
    const err = VaultError.sessionFileError("parse failed");
    expect(err.message).toBe("Session file error: parse failed");
  });

  it("sessionKeystoreUnavailable() names the scheme, the cause and the opt-out", () => {
    const err = VaultError.sessionKeystoreUnavailable("dpapi", "helper timed out");
    expect(err.code).toBe(ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);
    expect(err.statusCode).toBe(501);
    expect(err.message).toBe(
      "Session keystore unavailable: the dpapi keystore could not protect the session key (helper timed out). Repair the keystore and unlock again, or set HARPOC_SESSION_KEYSTORE=off to keep the session under file permissions only",
    );
  });

  it("sessionKeystoreUnavailable() without a cause names the scheme and the opt-out alone", () => {
    const err = VaultError.sessionKeystoreUnavailable("dpapi");
    expect(err.code).toBe(ErrorCode.SESSION_KEYSTORE_UNAVAILABLE);
    expect(err.message).toBe(
      "Session keystore unavailable: the dpapi keystore could not protect the session key. Repair the keystore and unlock again, or set HARPOC_SESSION_KEYSTORE=off to keep the session under file permissions only",
    );
  });

  it("sshClientUnsupported() names the directory and the native client only", () => {
    const err = VaultError.sshClientUnsupported("C:\\Program Files\\Git\\usr\\bin");
    expect(err.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(err.statusCode).toBe(501);
    expect(err.message).toBe(
      "Unsupported ssh client: the binary resolved under C:\\Program Files\\Git\\usr\\bin is an MSYS/Cygwin build (msys-2.0.dll or cygwin1.dll beside it), which cannot reach the vault's named-pipe ssh-agent; allowlist the native Win32-OpenSSH client (C:\\Windows\\System32\\OpenSSH\\ssh.exe) and put its directory ahead of Git's usr\\bin on PATH",
    );
  });

  it.each([
    [
      "no_block",
      "SSH bootstrap not allowed: the secret's injection policy holds no bootstrap block",
    ],
    ["target", "SSH bootstrap not allowed: host, user or port is not the bootstrap block's"],
    ["key", "SSH bootstrap not allowed: the public key is not one the bootstrap block lists"],
    ["sudoers", "SSH bootstrap not allowed: the bootstrap block does not allow the sudoers rule"],
    [
      "bootstrap_only",
      "Use refused: the secret holds an ssh bootstrap block and serves the ssh bootstrap alone",
    ],
  ] as const)(
    "sshBootstrapNotAllowed(%s) maps to 403 with its fixed text and no details",
    (reason, text) => {
      const err = VaultError.sshBootstrapNotAllowed(reason);
      expect(err.code).toBe(ErrorCode.SSH_BOOTSTRAP_NOT_ALLOWED);
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe(text);
      expect(err.details).toBeUndefined();
    },
  );

  it("sshPasswordNotOffered() maps to 502 with one fixed text", () => {
    const err = VaultError.sshPasswordNotOffered();
    expect(err.code).toBe(ErrorCode.SSH_PASSWORD_NOT_OFFERED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("SSH bootstrap refused: the server does not offer password login");
  });

  it("sshPasswordRefused() maps to 502 and says a repeat can lock the vault host out of the server", () => {
    const err = VaultError.sshPasswordRefused();
    expect(err.code).toBe(ErrorCode.SSH_PASSWORD_REFUSED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe(
      "SSH bootstrap refused: the server refused the stored password; repeating the bootstrap can lock the vault host out of the server",
    );
  });

  it.each([
    ["refused", "not_attempted"],
    ["not_attempted", "unsupported"],
  ] as const)(
    "sshBootstrapStepFailed(dropIn, key) names the two words and nothing else: %s, %s",
    (dropIn, key) => {
      const err = VaultError.sshBootstrapStepFailed(dropIn, key);
      expect(err.code).toBe(ErrorCode.SSH_BOOTSTRAP_STEP_FAILED);
      expect(err.statusCode).toBe(502);
      expect(err.message).toBe(
        `SSH bootstrap failed: no key was installed (sudoers: ${dropIn}, key: ${key})`,
      );
      expect(err.details).toBeUndefined();
    },
  );

  it("sshBootstrapUnconfirmed() maps to 502 and says a key and a sudoers drop-in may be installed", () => {
    const err = VaultError.sshBootstrapUnconfirmed();
    expect(err.code).toBe(ErrorCode.SSH_BOOTSTRAP_UNCONFIRMED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe(
      "SSH bootstrap unconfirmed: a bootstrap of this secret has no confirmed outcome, so the secret was ended; a key and a sudoers drop-in may be installed on the host",
    );
  });

  it("sshBootstrapInFlight() maps to 409", () => {
    const err = VaultError.sshBootstrapInFlight();
    expect(err.code).toBe(ErrorCode.SSH_BOOTSTRAP_IN_FLIGHT);
    expect(err.statusCode).toBe(409);
    expect(err.message).toBe(
      "SSH bootstrap in flight: another bootstrap of this secret is running",
    );
  });

  it("sshBootstrapOnWindows() is SSH_CLIENT_UNSUPPORTED (501) with its fixed text", () => {
    const err = VaultError.sshBootstrapOnWindows();
    expect(err.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(err.statusCode).toBe(501);
    expect(err.message).toBe(
      "Unsupported ssh client: the ssh bootstrap is not served on a Windows vault host",
    );
  });

  it("sshClientBelowFloor() names the version found, or that none was read", () => {
    const unread = VaultError.sshClientBelowFloor(null, "8.4");
    expect(unread.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(unread.statusCode).toBe(501);
    expect(unread.message).toBe(
      "Unsupported ssh client: its version could not be read; an ssh bootstrap needs OpenSSH 8.4 or later",
    );
    expect(unread.details).toBeUndefined();
    const older = VaultError.sshClientBelowFloor("8.0", "8.4");
    expect(older.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(older.statusCode).toBe(501);
    expect(older.message).toBe(
      "Unsupported ssh client: OpenSSH 8.0 is older than 8.4, which an ssh bootstrap needs",
    );
    expect(older.details).toBeUndefined();
  });

  it('sshClientBelowFloor(…, "render") names the render', () => {
    const unread = VaultError.sshClientBelowFloor(null, "8.4", "render");
    expect(unread.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(unread.statusCode).toBe(501);
    expect(unread.message).toBe(
      "Unsupported ssh client: its version could not be read; an sftp render needs OpenSSH 8.4 or later",
    );
    expect(unread.details).toBeUndefined();
    const older = VaultError.sshClientBelowFloor("8.0", "8.4", "render");
    expect(older.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
    expect(older.statusCode).toBe(501);
    expect(older.message).toBe(
      "Unsupported ssh client: OpenSSH 8.0 is older than 8.4, which an sftp render needs",
    );
    expect(older.details).toBeUndefined();
  });

  it.each([
    [
      "read",
      "Unsupported ssh client: it does not know the key type ssh-mldsa44-ed25519, which needs OpenSSH 10.6 or later",
    ],
    [
      "unread",
      "Unsupported ssh client: its key types could not be read; the key type ssh-mldsa44-ed25519 needs OpenSSH 10.6 or later",
    ],
  ] as const)(
    "sshClientLacksKeyType(%j) is SSH_CLIENT_UNSUPPORTED (501) with a fixed text of its own, recorded",
    (list, text) => {
      const err = VaultError.sshClientLacksKeyType(list);
      expect(err.code).toBe(ErrorCode.SSH_CLIENT_UNSUPPORTED);
      expect(err.statusCode).toBe(501);
      expect(err.message).toBe(text);
      expect(err.details).toBeUndefined();
      expect(recordOf(err)).toBeDefined();
    },
  );

  it("pqKeyExchangeRequired: one code, 502, a fixed text a reason", () => {
    const TEXT: Record<PqKeyExchangeRefusal, string> = {
      context:
        "A post-quantum key exchange is required, which this context or a connection without TLS cannot give",
      "ssh-client":
        "A post-quantum key exchange is required, and the ssh client lists none of those that count: mlkem768x25519-sha256 (OpenSSH 9.9 or later), mlkem768nistp256-sha256, mlkem1024nistp384-sha384",
      node: "A post-quantum key exchange is required, and this Node.js offers none (it needs OpenSSL 3.5 or later)",
      refused: "A post-quantum key exchange is required, and the server did not agree to one",
    };
    for (const reason of Object.keys(TEXT) as PqKeyExchangeRefusal[]) {
      const err = VaultError.pqKeyExchangeRequired(reason);
      expect([err.code, err.statusCode, err.message]).toEqual([
        "PQ_KEY_EXCHANGE_REQUIRED",
        502,
        TEXT[reason],
      ]);
      expect(recordOf(err)).toBeDefined();
    }
  });

  it.each([
    {
      factory: VaultError.renderEntryNotFound,
      code: ErrorCode.RENDER_ENTRY_NOT_FOUND,
      status: 404,
      text: "SFTP render refused: the secret's injection policy holds no render entry of that name",
    },
    {
      factory: VaultError.renderInFlight,
      code: ErrorCode.RENDER_IN_FLIGHT,
      status: 409,
      text: "SFTP render in flight: another render to the same host, port and path is running",
    },
    {
      factory: VaultError.renderSlotRefused,
      code: ErrorCode.RENDER_SLOT_REFUSED,
      status: 403,
      text: "SFTP render refused: a slot of the entry's template cannot be served to this call",
    },
    {
      factory: VaultError.renderSlotUnsupported,
      code: ErrorCode.RENDER_SLOT_UNSUPPORTED,
      status: 400,
      text: "SFTP render refused: a slot's secret is one a render does not serve",
    },
    {
      factory: VaultError.renderNotApproved,
      code: ErrorCode.RENDER_NOT_APPROVED,
      status: 403,
      text: "SFTP render refused: a slot's secret has not approved the entry as it stands",
    },
    {
      factory: VaultError.renderValueUnsupported,
      code: ErrorCode.RENDER_VALUE_UNSUPPORTED,
      status: 400,
      text: "SFTP render refused: a value does not fit the template: every value is UTF-8 text without a NUL, 1 to 65536 bytes, and beside other text only of A-Z, a-z, 0-9 and . _ ~ + / = : @ % -",
    },
    {
      factory: VaultError.renderOnlyKey,
      code: ErrorCode.RENDER_ONLY_KEY,
      status: 403,
      text: "Use refused: the secret holds a render entry and serves the sftp render alone",
    },
    {
      factory: VaultError.renderFailed,
      code: ErrorCode.RENDER_FAILED,
      status: 502,
      text: "SFTP render failed: the file is not confirmed written; the key's audit row holds the reason",
    },
  ] as const)(
    "render factories map to their status with one fixed text and no details: $code",
    ({ factory, code, status, text }) => {
      const err = factory();
      expect(err.code).toBe(code);
      expect(err.statusCode).toBe(status);
      expect(err.message).toBe(text);
      expect(err.details).toBeUndefined();
    },
  );

  it("misdirectedRequest() names the parsed hostname, or the missing header", () => {
    const host = VaultError.misdirectedRequest("Host", "evil.example");
    expect(host.code).toBe(ErrorCode.MISDIRECTED_REQUEST);
    expect(host.statusCode).toBe(421);
    expect(host.message).toBe(
      "Misdirected request: the Host header names evil.example, which this listener does not serve — start the server with --allowed-host <name> for every name clients use to reach it",
    );
    expect(VaultError.misdirectedRequest("Origin", null).message).toBe(
      "Misdirected request: the Origin header is missing or unparsable — start the server with --allowed-host <name> for every name clients use to reach it",
    );
  });

  it("imapMoveUnsupported() keeps IMAP_OPERATION_FAILED and points at copy", () => {
    const err = VaultError.imapMoveUnsupported("mail.example:993");
    expect(err.code).toBe(ErrorCode.IMAP_OPERATION_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe(
      "IMAP operation 'move' refused: mail.example:993 advertises neither MOVE (RFC 6851) nor UIDPLUS (RFC 4315), so a move could only complete with a mailbox-wide EXPUNGE; use 'copy', then 'store' (\\Deleted) and 'expunge' explicitly if that is acceptable",
    );
  });

  it("weakPassword()", () => {
    const err = VaultError.weakPassword(8);
    expect(err.code).toBe(ErrorCode.WEAK_PASSWORD);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("Password must be at least 8 characters");
  });

  it("oauthFlowFailed() without detail", () => {
    const err = VaultError.oauthFlowFailed();
    expect(err.code).toBe(ErrorCode.OAUTH_FLOW_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("OAuth flow failed");
  });

  it("oauthFlowFailed() with detail", () => {
    const err = VaultError.oauthFlowFailed("provider unreachable");
    expect(err.message).toBe("OAuth flow failed: provider unreachable");
  });

  it("oauthCallbackTimeout()", () => {
    const err = VaultError.oauthCallbackTimeout();
    expect(err.code).toBe(ErrorCode.OAUTH_CALLBACK_TIMEOUT);
    expect(err.statusCode).toBe(504);
  });

  it("oauthInvalidState()", () => {
    const err = VaultError.oauthInvalidState();
    expect(err.code).toBe(ErrorCode.OAUTH_INVALID_STATE);
    expect(err.statusCode).toBe(400);
  });

  it("oauthTokenExchangeFailed() without detail", () => {
    const err = VaultError.oauthTokenExchangeFailed();
    expect(err.code).toBe(ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("OAuth token exchange failed");
  });

  it("oauthTokenExchangeFailed() with detail", () => {
    const err = VaultError.oauthTokenExchangeFailed("invalid grant");
    expect(err.message).toBe("OAuth token exchange failed: invalid grant");
  });

  it("oauthRefreshFailed() without detail", () => {
    const err = VaultError.oauthRefreshFailed();
    expect(err.code).toBe(ErrorCode.OAUTH_REFRESH_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("OAuth token refresh failed");
  });

  it("oauthRefreshFailed() with detail", () => {
    const err = VaultError.oauthRefreshFailed("refresh token revoked");
    expect(err.message).toBe("OAuth token refresh failed: refresh token revoked");
  });

  it("oauthProviderNotFound()", () => {
    const err = VaultError.oauthProviderNotFound("unknown-provider");
    expect(err.code).toBe(ErrorCode.OAUTH_PROVIDER_NOT_FOUND);
    expect(err.statusCode).toBe(404);
    expect(err.message).toBe("OAuth provider not found: unknown-provider");
  });

  it("oauthNotConfigured() without handle", () => {
    const err = VaultError.oauthNotConfigured();
    expect(err.code).toBe(ErrorCode.OAUTH_NOT_CONFIGURED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("OAuth not configured for secret");
  });

  it("oauthNotConfigured() with handle", () => {
    const err = VaultError.oauthNotConfigured("secret://my-key");
    expect(err.message).toBe("OAuth not configured for secret: secret://my-key");
  });

  it("certInvalid() without detail", () => {
    const err = VaultError.certInvalid();
    expect(err.code).toBe(ErrorCode.CERT_INVALID);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("Certificate invalid");
  });

  it("certInvalid() with detail", () => {
    const err = VaultError.certInvalid("malformed PEM");
    expect(err.message).toBe("Certificate invalid: malformed PEM");
  });

  it("certExpired() without subject", () => {
    const err = VaultError.certExpired();
    expect(err.code).toBe(ErrorCode.CERT_EXPIRED);
    expect(err.statusCode).toBe(410);
    expect(err.message).toBe("Certificate expired");
  });

  it("certExpired() with subject", () => {
    const err = VaultError.certExpired("CN=example.com");
    expect(err.message).toBe("Certificate expired: CN=example.com");
  });

  it("certPrivateKeyMismatch()", () => {
    const err = VaultError.certPrivateKeyMismatch();
    expect(err.code).toBe(ErrorCode.CERT_PRIVATE_KEY_MISMATCH);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("Private key does not match certificate");
  });

  it("certPrivateKeyMismatch() of a certificate request", () => {
    const err = VaultError.certPrivateKeyMismatch("certificate request");
    expect(err.code).toBe(ErrorCode.CERT_PRIVATE_KEY_MISMATCH);
    expect(err.message).toBe("Private key does not match certificate request");
  });

  it("certAcmeFailed() without detail", () => {
    const err = VaultError.certAcmeFailed();
    expect(err.code).toBe(ErrorCode.CERT_ACME_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("ACME operation failed");
  });

  it("certAcmeFailed() with detail", () => {
    const err = VaultError.certAcmeFailed("challenge failed");
    expect(err.message).toBe("ACME operation failed: challenge failed");
  });

  it("certCsrFailed() without detail", () => {
    const err = VaultError.certCsrFailed();
    expect(err.code).toBe(ErrorCode.CERT_CSR_FAILED);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("CSR generation failed");
  });

  it("certCsrFailed() with detail", () => {
    const err = VaultError.certCsrFailed("invalid subject");
    expect(err.message).toBe("CSR generation failed: invalid subject");
  });

  it("certNotConfigured() without handle", () => {
    const err = VaultError.certNotConfigured();
    expect(err.code).toBe(ErrorCode.CERT_NOT_CONFIGURED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("Certificate not configured for secret");
  });

  it("certNotConfigured() with handle", () => {
    const err = VaultError.certNotConfigured("secret://my-cert");
    expect(err.message).toBe("Certificate not configured for secret: secret://my-cert");
  });

  it("certValueUnsupported() without handle", () => {
    const err = VaultError.certValueUnsupported();
    expect(err.code).toBe(ErrorCode.CERT_VALUE_UNSUPPORTED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("Certificate secrets cannot be used as a raw value");
  });

  it("certValueUnsupported() with handle", () => {
    const err = VaultError.certValueUnsupported("secret://my-cert");
    expect(err.message).toBe("Certificate secrets cannot be used as a raw value: secret://my-cert");
  });

  it("urlNotAllowed() without url", () => {
    const err = VaultError.urlNotAllowed();
    expect(err.code).toBe(ErrorCode.URL_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("URL not in secret allowlist");
  });

  it("urlNotAllowed() with url", () => {
    const err = VaultError.urlNotAllowed("https://evil.com/steal");
    expect(err.message).toBe("URL not in secret allowlist: https://evil.com/steal");
  });

  it("responseModeNotAllowed()", () => {
    const err = VaultError.responseModeNotAllowed("full", "status_only");
    expect(err.code).toBe(ErrorCode.RESPONSE_MODE_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toContain('"full"');
    expect(err.message).toContain('"status_only"');
  });

  it("commandNotAllowed() without command", () => {
    const err = VaultError.commandNotAllowed();
    expect(err.code).toBe(ErrorCode.COMMAND_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("Command not in secret allowlist");
  });

  it("commandNotAllowed() with command", () => {
    const err = VaultError.commandNotAllowed("curl");
    expect(err.message).toBe("Command not in secret allowlist: curl");
  });

  it("interpreterNotAcknowledged() names each non-empty tier", () => {
    const err = VaultError.interpreterNotAcknowledged(["python", "/usr/bin/node"]);
    expect(err.code).toBe(ErrorCode.INTERPRETER_NOT_ACKNOWLEDGED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toContain("python, /usr/bin/node");
    expect(err.message).toContain("--acknowledge-interpreter");
    expect(VaultError.interpreterNotAcknowledged(["python"]).message).toBe(
      "Refusing to allowlist known interpreter(s): python — allowlisting an interpreter or exec wrapper collapses the capability ladder for this secret; pass the explicit acknowledgement (--acknowledge-interpreter / acknowledge_interpreters) to proceed",
    );
    expect(VaultError.interpreterNotAcknowledged([], ["sudo", "tar"]).message).toContain(
      "Refusing to allowlist exec wrapper(s): sudo, tar — ",
    );
    const both = VaultError.interpreterNotAcknowledged(["python"], ["sudo"]);
    expect(both.code).toBe(ErrorCode.INTERPRETER_NOT_ACKNOWLEDGED);
    expect(both.message).toContain("known interpreter(s): python and exec wrapper(s): sudo");
  });

  it("networkIsolationUnavailable() names the reason, both Linux tiers and the remediation", () => {
    const err = VaultError.networkIsolationUnavailable("unsupported platform: win32");
    expect(err.code).toBe(ErrorCode.NETWORK_ISOLATION_UNAVAILABLE);
    expect(err.statusCode).toBe(501);
    expect(err.message).toContain("unsupported platform: win32");
    expect(err.message).toContain("unshare, or bubblewrap's bwrap as the second tier");
    expect(err.message).toContain("--no-network-isolation");
  });

  it("fsIsolationUnavailable names the reason, both Linux tiers, the platforms and the remediation", () => {
    const err = VaultError.fsIsolationUnavailable("unsupported platform: win32");
    expect(err.code).toBe(ErrorCode.FS_ISOLATION_UNAVAILABLE);
    expect(err.message).toContain("unsupported platform: win32");
    expect(err.message).toContain("or bubblewrap's bwrap as the second tier");
    expect(err.message).toContain("--no-fs-isolation");
    expect(err.message).not.toMatch(/secret value/i);
  });

  it("processSpawnFailed() without detail", () => {
    const err = VaultError.processSpawnFailed();
    expect(err.code).toBe(ErrorCode.PROCESS_SPAWN_FAILED);
    expect(err.statusCode).toBe(500);
    expect(err.message).toBe("Process spawn failed");
  });

  it("processSpawnFailed() with detail", () => {
    const err = VaultError.processSpawnFailed("ENOENT");
    expect(err.message).toBe("Process spawn failed: ENOENT");
  });

  it("processTimeout()", () => {
    const err = VaultError.processTimeout();
    expect(err.code).toBe(ErrorCode.PROCESS_TIMEOUT);
    expect(err.statusCode).toBe(504);
    expect(err.message).toBe("Process timed out");
  });

  it("processOutputLimit()", () => {
    const err = VaultError.processOutputLimit();
    expect(err.code).toBe(ErrorCode.PROCESS_OUTPUT_LIMIT);
    expect(err.statusCode).toBe(413);
    expect(err.message).toBe("Process output exceeded limit");
  });

  it("invalidProcessConfig()", () => {
    const err = VaultError.invalidProcessConfig("env_var required");
    expect(err.code).toBe(ErrorCode.INVALID_PROCESS_CONFIG);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("env_var required");
  });

  it("mcpServerNotConfigured() with handle", () => {
    const err = VaultError.mcpServerNotConfigured("secret://gh");
    expect(err.code).toBe(ErrorCode.MCP_SERVER_NOT_CONFIGURED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("MCP server not configured for secret: secret://gh");
  });

  it("mcpServerMismatch()", () => {
    const err = VaultError.mcpServerMismatch("other-mcp", "github-mcp");
    expect(err.code).toBe(ErrorCode.MCP_SERVER_MISMATCH);
    expect(err.message).toBe(
      "MCP server 'other-mcp' does not match configured server 'github-mcp'",
    );
  });

  it("mcpConnectFailed() with detail", () => {
    const err = VaultError.mcpConnectFailed("github-mcp", "spawn ENOENT");
    expect(err.code).toBe(ErrorCode.MCP_CONNECT_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.details).toEqual({ server: "github-mcp" });
    expect(err.message).toBe("Failed to connect to MCP server 'github-mcp': spawn ENOENT");
  });

  it("mcpServerCrashed() carries exit forensics", () => {
    const err = VaultError.mcpServerCrashed("github-mcp", 1, null);
    expect(err.code).toBe(ErrorCode.MCP_SERVER_CRASHED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("MCP server 'github-mcp' exited unexpectedly");
    expect(err.details).toEqual({ server: "github-mcp", exit_code: 1, signal: null });
  });

  it("mcpProtocolError()", () => {
    const err = VaultError.mcpProtocolError("github-mcp", "unknown tool");
    expect(err.code).toBe(ErrorCode.MCP_PROTOCOL_ERROR);
    expect(err.message).toBe("MCP protocol error from server 'github-mcp': unknown tool");
  });

  it("mcpTimeout()", () => {
    const err = VaultError.mcpTimeout("github-mcp");
    expect(err.code).toBe(ErrorCode.MCP_TIMEOUT);
    expect(err.statusCode).toBe(504);
    expect(err.details).toEqual({ server: "github-mcp" });
  });

  it("keyPassphraseInvalid()", () => {
    const err = VaultError.keyPassphraseInvalid();
    expect(err.code).toBe(ErrorCode.KEY_PASSPHRASE_INVALID);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe(
      "Could not decrypt the private key: wrong passphrase or corrupted key material",
    );
  });

  it("encryptedKeyUnsupported()", () => {
    const err = VaultError.encryptedKeyUnsupported();
    expect(err.code).toBe(ErrorCode.ENCRYPTED_KEY_UNSUPPORTED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe(
      "Encrypted OpenSSH-format keys are not supported (bcrypt-pbkdf is outside node:crypto). " +
        "Convert a copy of the key file, import the copy and delete it. " +
        "RSA, ECDSA: `ssh-keygen -p -m PKCS8 -f <copy>`, with the passphrase given again as the new one — the vault decrypts at import. " +
        "Ed25519: the same command, with OpenSSH 10.3 or later; where the copy stays in OpenSSH's format, and for ssh-mldsa44-ed25519, " +
        "strip the passphrase with `ssh-keygen -p -f <copy>` and an empty new one at its prompt, which leaves the key in clear in the copy " +
        "(the vault stores the key under its own encryption either way)",
    );
  });

  it("encryptedKeyUnsupported(message) keeps the code and status with an overridden message", () => {
    const err = VaultError.encryptedKeyUnsupported(ENCRYPTED_KEY_IMPORT_REFUSAL);
    expect(err.code).toBe(ErrorCode.ENCRYPTED_KEY_UNSUPPORTED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe(ENCRYPTED_KEY_IMPORT_REFUSAL);
  });

  it("recipientNotAllowed() names the recipient", () => {
    const err = VaultError.recipientNotAllowed("someone@example.com");
    expect(err.code).toBe(ErrorCode.RECIPIENT_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toContain("someone@example.com");
  });

  it("attachmentPolicyRequired() names the admin fix", () => {
    const err = VaultError.attachmentPolicyRequired();
    expect(err.code).toBe(ErrorCode.ATTACHMENT_POLICY_REQUIRED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toContain("secret allow <handle> --recipient");
  });

  it("attachmentRejected() names the reason", () => {
    const err = VaultError.attachmentRejected("extension .exe is not permitted");
    expect(err.code).toBe(ErrorCode.ATTACHMENT_REJECTED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toContain("extension .exe is not permitted");
  });

  it("imapMutationNotAllowed() points at the read-only policy", () => {
    const err = VaultError.imapMutationNotAllowed("delete");
    expect(err.code).toBe(ErrorCode.IMAP_MUTATION_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toContain("delete");
    expect(err.message).toMatch(/read-only/i);
  });

  it("strictTreeExitUnavailable() names the reason and the flag that lifts it", () => {
    const err = VaultError.strictTreeExitUnavailable("probe run exited 9010");
    expect(err.code).toBe(ErrorCode.STRICT_TREE_EXIT_UNAVAILABLE);
    expect(err.statusCode).toBe(501);
    expect(err.message).toContain("probe run exited 9010");
    expect(err.message).toContain("--no-strict-tree-exit");
    expect(err.message).not.toMatch(/taskkill/);
  });

  it("smtpStarttlsUnavailable() names the host", () => {
    const err = VaultError.smtpStarttlsUnavailable("smtp.example.com");
    expect(err.code).toBe(ErrorCode.SMTP_STARTTLS_UNAVAILABLE);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("smtp.example.com");
  });

  it("smtpDeliveryFailed() names the origin", () => {
    const err = VaultError.smtpDeliveryFailed("smtp.example.com:587");
    expect(err.code).toBe(ErrorCode.SMTP_DELIVERY_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("smtp.example.com:587");
  });

  it("imapOperationFailed() names the origin and operation", () => {
    const err = VaultError.imapOperationFailed("imap.example.com:993", "fetch");
    expect(err.code).toBe(ErrorCode.IMAP_OPERATION_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("imap.example.com:993");
    expect(err.message).toContain("fetch");
  });

  it("websocketConnectFailed() names the origin", () => {
    const err = VaultError.websocketConnectFailed("wss://example.com/socket");
    expect(err.code).toBe(ErrorCode.WEBSOCKET_CONNECT_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("wss://example.com/socket");
  });

  it("sftpOperationFailed() names the exit code", () => {
    const err = VaultError.sftpOperationFailed(2);
    expect(err.code).toBe(ErrorCode.SFTP_OPERATION_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("2");
  });

  it("dockerOperationFailed() names the exit code", () => {
    const err = VaultError.dockerOperationFailed(125);
    expect(err.code).toBe(ErrorCode.DOCKER_OPERATION_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toContain("125");
  });

  it("sftpOperationFailed() and dockerOperationFailed() name an exit code that is not known unknown", () => {
    expect(VaultError.sftpOperationFailed(null).message).toBe(
      "SFTP operation failed (exit code unknown)",
    );
    expect(VaultError.dockerOperationFailed(null).message).toBe(
      "Docker operation failed (exit code unknown)",
    );
  });

  it("agentNotFound() names the agent and the register fix", () => {
    const err = VaultError.agentNotFound("claude-code");
    expect(err.code).toBe(ErrorCode.AGENT_NOT_FOUND);
    expect(err.statusCode).toBe(404);
    expect(err.message).toContain('"claude-code"');
    expect(err.message).toContain("harpoc agent register claude-code");
  });

  it("agentInactive() names the agent and the activate fix", () => {
    const err = VaultError.agentInactive("claude-code");
    expect(err.code).toBe(ErrorCode.AGENT_INACTIVE);
    expect(err.statusCode).toBe(403);
    expect(err.message).toContain('"claude-code"');
    expect(err.message).toContain("harpoc agent activate claude-code");
  });

  it("agentExists() names the agent", () => {
    const err = VaultError.agentExists("claude-code");
    expect(err.code).toBe(ErrorCode.AGENT_EXISTS);
    expect(err.statusCode).toBe(409);
    expect(err.message).toBe('Agent already registered: "claude-code"');
  });

  it("missingDependency() names the specifier and the remedy", () => {
    const err = VaultError.missingDependency("@harpoc/oauth-proxy");
    expect(err.code).toBe(ErrorCode.MISSING_DEPENDENCY);
    expect(err.statusCode).toBe(501);
    expect(err.message).toBe(
      'Optional dependency "@harpoc/oauth-proxy" is not installed. Install it to use this feature.',
    );
  });

  it("restModeUnsupported() names the command and the in-process remedy", () => {
    const err = VaultError.restModeUnsupported("unlock");
    expect(err.code).toBe(ErrorCode.REST_MODE_UNSUPPORTED);
    expect(err.statusCode).toBe(501);
    expect(err.message).toBe("unlock has no REST mode; run it on the vault host");
  });

  it("sessionModeConflict() maps to 400 and names the flag and the memory session it needs, never a value", () => {
    const err = VaultError.sessionModeConflict("--issue-token");
    expect(err.code).toBe(ErrorCode.SESSION_MODE_CONFLICT);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe(
      "--issue-token requires --session memory: on a session file the daemon would seal when the session expires or an administrator unlocks the vault",
    );
    expect(err.details).toBeUndefined();
  });

  it("proxyPlaceholderDenied() names the origin and the opt-in remedy, nothing else", () => {
    const err = VaultError.proxyPlaceholderDenied("https://api.github.com");
    expect(err.code).toBe(ErrorCode.PROXY_PLACEHOLDER_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Placeholder refused for https://api.github.com: the secret is not enabled for the egress proxy (harpoc secret allow --proxy)",
    );
  });

  it("proxyPathPlacementDenied() names the origin and the path opt-in's remedy, nothing else", () => {
    const err = VaultError.proxyPathPlacementDenied("https://api.telegram.org");
    expect(err.code).toBe(ErrorCode.PROXY_PLACEHOLDER_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Placeholder refused for https://api.telegram.org: the secret is not enabled for this position in the path (harpoc secret allow --proxy-path [prefix])",
    );
  });

  it("proxyPathOnlyDenied() names the origin and the remedy that lifts the path opt-in, nothing else", () => {
    const err = VaultError.proxyPathOnlyDenied("https://api.telegram.org");
    expect(err.code).toBe(ErrorCode.PROXY_PLACEHOLDER_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Placeholder refused for https://api.telegram.org: the secret is enabled for a position in the path alone (harpoc secret allow --no-proxy-path lifts it)",
    );
    expect(err.details).toBeUndefined();
  });

  it("proxyMultiplePlaceholders() names the origin and the one-placeholder rule", () => {
    const err = VaultError.proxyMultiplePlaceholders("https://api.github.com");
    expect(err.code).toBe(ErrorCode.PROXY_PLACEHOLDER_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Placeholder refused for https://api.github.com: one placeholder per request",
    );
  });

  it("proxyUpstreamFailed() maps to 502 and names the origin only", () => {
    const err = VaultError.proxyUpstreamFailed("https://api.github.com");
    expect(err.code).toBe(ErrorCode.PROXY_UPSTREAM_FAILED);
    expect(err.statusCode).toBe(502);
    expect(err.message).toBe("Egress proxy upstream request failed: https://api.github.com");
  });

  it.each(["refused", "timeout", "tls"] as const)(
    "proxyUpstreamFailed names the %s class in its message and never the upstream text",
    (reason) => {
      const err = VaultError.proxyUpstreamFailed("https://api.github.com", reason);
      expect(err.code).toBe(ErrorCode.PROXY_UPSTREAM_FAILED);
      expect(err.message).toBe(
        `Egress proxy upstream request failed (${reason}): https://api.github.com`,
      );
      expect(err.message).not.toMatch(/ECONNREFUSED|UND_ERR|self.signed|DEPTH_ZERO/);
    },
  );

  it.each([
    ["unbound", "the connection is not bound to a host (session-bind@openssh.com)"],
    [
      "forwarding",
      "the connection was bound for agent forwarding, which the socket does not serve",
    ],
    ["not_userauth", "the data to sign is not a user authentication request for the key"],
    ["session_mismatch", "the user authentication request is not for the bound session"],
    ["host_unpinned", "the bound host key matches no pinned known_hosts line of the secret"],
  ] as const)(
    "sshAgentUnbound(%s) maps to 403 with its fixed text and the reason in details, never a value",
    (reason, text) => {
      const err = VaultError.sshAgentUnbound(reason);
      expect(err.code).toBe(ErrorCode.SSH_AGENT_UNBOUND);
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe(`Agent socket signature refused: ${text}`);
      expect(err.details).toEqual({ reason });
    },
  );

  it("localPathNotAllowed() maps to 403 with one fixed message that names no path", () => {
    const err = VaultError.localPathNotAllowed();
    expect(err.code).toBe(ErrorCode.LOCAL_PATH_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("sftp local path is not inside a directory the secret's policy lists");
    expect(err.details).toBeUndefined();
  });

  it("localPathProtected() carries the same code and status with its own fixed message that names no path", () => {
    const err = VaultError.localPathProtected();
    expect(err.code).toBe(ErrorCode.LOCAL_PATH_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("git working directory is inside a directory the vault protects");
    expect(err.details).toBeUndefined();
  });

  it("workTreeHoldsProtectedPath() carries the same code and status with its own fixed message that names no path", () => {
    const err = VaultError.workTreeHoldsProtectedPath();
    expect(err.code).toBe(ErrorCode.LOCAL_PATH_NOT_ALLOWED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe("git work tree holds a path the vault protects");
    expect(err.details).toBeUndefined();
  });

  it("invalidUnlockKey() maps to 401 like invalidPassword() and carries no detail", () => {
    const err = VaultError.invalidUnlockKey();
    expect(err.code).toBe(ErrorCode.INVALID_UNLOCK_KEY);
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe("Invalid unlock key");
    expect(err.details).toBeUndefined();
  });

  it("invalidUnlockKey(detail) renders the reader's wrong-length detail after a colon", () => {
    const err = VaultError.invalidUnlockKey(
      "/etc/harpoc/unlock.key holds 31 bytes; an unlock key file holds exactly 32 raw bytes",
    );
    expect(err.code).toBe(ErrorCode.INVALID_UNLOCK_KEY);
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe(
      "Invalid unlock key: /etc/harpoc/unlock.key holds 31 bytes; an unlock key file holds exactly 32 raw bytes",
    );
    expect(err.details).toBeUndefined();
  });

  it("unlockKeyNotEnrolled() maps to 400 and names the enrol command", () => {
    const err = VaultError.unlockKeyNotEnrolled();
    expect(err.code).toBe(ErrorCode.UNLOCK_KEY_NOT_ENROLLED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe("No unlock key is enrolled for this vault (harpoc unlock-key enroll)");
  });

  it.each([
    ["symlink", "is a symbolic link; name the file itself"],
    ["owner", "is owned by another account"],
    ["mode", "has permission bits that grant access beyond its owner"],
    [
      "acl",
      "grants access to an account other than this process's account, SYSTEM and Administrators",
    ],
    ["acl_unverified", "has an access list that could not be read"],
  ] as const)(
    "unlockKeySourceUnsafe(%s) maps to 400 with the path, its fixed text and the reason in details",
    (reason, text) => {
      const err = VaultError.unlockKeySourceUnsafe("/etc/harpoc/unlock.key", reason);
      expect(err.code).toBe(ErrorCode.UNLOCK_KEY_SOURCE_UNSAFE);
      expect(err.statusCode).toBe(400);
      expect(err.message).toBe(`Unlock key source refused: /etc/harpoc/unlock.key ${text}`);
      expect(err.details).toEqual({ reason });
    },
  );

  it("unlockKeySourceUnsafe() appends the observed fact in parentheses and never a byte of a key", () => {
    const err = VaultError.unlockKeySourceUnsafe("/etc/harpoc/unlock.key", "mode", "mode 0640");
    expect(err.message).toBe(
      "Unlock key source refused: /etc/harpoc/unlock.key has permission bits that grant access beyond its owner (mode 0640)",
    );
    expect(err.details).toEqual({ reason: "mode" });
  });

  it("unlockKeyPasswordRequired() maps to 403 and names the password unlock", () => {
    const err = VaultError.unlockKeyPasswordRequired();
    expect(err.code).toBe(ErrorCode.UNLOCK_KEY_PASSWORD_REQUIRED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Enrolling or revoking an unlock key requires an unlock by password in this process",
    );
  });

  it.each([
    ["api.github.com", 443, "CONNECT to api.github.com:443"],
    ["127.0.0.1", 8443, "CONNECT to 127.0.0.1:8443"],
    ["::1", 443, "CONNECT to [::1]:443"],
    ["[::1]", 443, "CONNECT to [::1]:443"],
  ] as const)(
    "proxyConnectDenied(%s, %d, ca) maps to 403 and names the host and port alone",
    (host, port, head) => {
      const err = VaultError.proxyConnectDenied(host, port, "ca");
      expect(err.code).toBe(ErrorCode.PROXY_CONNECT_DENIED);
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe(
        `${head} is outside the proxy CA's name constraints (harpoc proxy ca init --name-constraints <host>…)`,
      );
      expect(err.details).toBeUndefined();
    },
  );

  it.each([
    [
      "ca",
      "is outside the proxy CA's name constraints (harpoc proxy ca init --name-constraints <host>…)",
    ],
    [
      "spec",
      "is neither a name of a loaded proxy CA nor among the caller's --proxy-pass-connect hosts (a wildcard admits names alone; an address and a port other than 443 need their own entry)",
    ],
    [
      "no_ca",
      "is not served: no proxy CA is loaded and no --proxy-pass-connect spec names the caller",
    ],
    [
      "brokered",
      "is not carried as a blind tunnel: a secret the caller may use through the proxy is allowed for that host and no proxy CA name covers it (harpoc proxy ca init --name-constraints <host>…)",
    ],
    ["deny", "is not carried as a blind tunnel: the caller's --proxy-pass-connect spec denies it"],
  ] as const)(
    "proxyConnectDenied(…, %s) is 403 PROXY_CONNECT_DENIED with its reason's own text after the authority",
    (reason, text) => {
      for (const [host, authority] of [
        ["example.com", "example.com:443"],
        ["2001:db8::1", "[2001:db8::1]:443"],
      ] as const) {
        const err = VaultError.proxyConnectDenied(host, 443, reason);
        expect(err.code).toBe(ErrorCode.PROXY_CONNECT_DENIED);
        expect(err.statusCode).toBe(403);
        expect(err.message).toBe(`CONNECT to ${authority} ${text}`);
        expect(err.details).toBeUndefined();
      }
    },
  );

  it("proxyPassDenied(host, port) is 403 PROXY_PASS_DENIED and names the host and port alone", () => {
    const err = VaultError.proxyPassDenied("downloads.claude.ai", 8443);
    expect(err.code).toBe(ErrorCode.PROXY_PASS_DENIED);
    expect(err.statusCode).toBe(403);
    expect(err.message).toBe(
      "Request to downloads.claude.ai:8443 is not carried without a secret: the caller's --proxy-pass-connect spec denies it",
    );
    expect(err.details).toBeUndefined();
  });

  it("proxyPassDenied(2001:db8::1, 443) brackets the IPv6 literal", () => {
    expect(VaultError.proxyPassDenied("2001:db8::1", 443).message).toBe(
      "Request to [2001:db8::1]:443 is not carried without a secret: the caller's --proxy-pass-connect spec denies it",
    );
  });

  it("proxyCaExists() is DUPLICATE_SECRET (409) and names --force", () => {
    const err = VaultError.proxyCaExists();
    expect(err.code).toBe(ErrorCode.DUPLICATE_SECRET);
    expect(err.statusCode).toBe(409);
    expect(err.message).toBe(
      "The Harpoc CA already exists (secret://harpoc-ca); harpoc proxy ca init --force replaces it",
    );
  });

  it("proxyCaNotConfigured() is CERT_NOT_CONFIGURED (400) and names proxy ca init", () => {
    const err = VaultError.proxyCaNotConfigured();
    expect(err.code).toBe(ErrorCode.CERT_NOT_CONFIGURED);
    expect(err.statusCode).toBe(400);
    expect(err.message).toBe(
      "No Harpoc CA in this vault (secret://harpoc-ca); harpoc proxy ca init creates one",
    );
  });

  it("proxyCaExpired() is CERT_EXPIRED (410) and names the expiry and the replacement", () => {
    const err = VaultError.proxyCaExpired("2026-11-16T10:00:00.000Z");
    expect(err.code).toBe(ErrorCode.CERT_EXPIRED);
    expect(err.statusCode).toBe(410);
    expect(err.message).toBe(
      "The Harpoc CA (secret://harpoc-ca) expired at 2026-11-16T10:00:00.000Z; harpoc proxy ca init --force issues a new one",
    );
  });

  it("proxyClassicalCaExists() is DUPLICATE_SECRET (409) and names --classical --force", () => {
    const err = VaultError.proxyClassicalCaExists();
    expect(err.code).toBe(ErrorCode.DUPLICATE_SECRET);
    expect(err.statusCode).toBe(409);
    expect(err.message).toBe(
      "The classical Harpoc CA already exists (secret://harpoc-ca-classical); harpoc proxy ca init --classical --force replaces it",
    );
  });

  it.each([
    [
      "no-primary",
      "A classical Harpoc CA stands beside a live ML-DSA-65 CA alone, and this vault holds no live CA (secret://harpoc-ca): run harpoc proxy ca init, then harpoc proxy ca init --classical",
    ],
    [
      "primary-not-post-quantum",
      "A classical Harpoc CA stands beside a live ML-DSA-65 CA alone, and this vault's CA is of another algorithm (secret://harpoc-ca): run harpoc proxy ca init --force, then harpoc proxy ca init --classical",
    ],
    [
      "no-classical",
      "This vault serves no classical Harpoc CA (secret://harpoc-ca-classical): run harpoc proxy ca init --classical, with --force where harpoc proxy ca status shows a classical CA that is not served",
    ],
  ] as const)(
    "proxyClassicalCaNotConfigured(%s) is CERT_NOT_CONFIGURED (400) and names its commands in the order they run",
    (reason, text) => {
      const err = VaultError.proxyClassicalCaNotConfigured(reason);
      expect(err.code).toBe(ErrorCode.CERT_NOT_CONFIGURED);
      expect(err.statusCode).toBe(400);
      expect(err.message).toBe(text);
      expect(err.details).toBeUndefined();
    },
  );

  it("v1.3 context factory messages never contain the word 'password'", () => {
    const messages = [
      VaultError.recipientNotAllowed("someone@example.com").message,
      VaultError.attachmentPolicyRequired().message,
      VaultError.attachmentRejected("extension .exe is not permitted").message,
      VaultError.imapMutationNotAllowed("delete").message,
      VaultError.smtpStarttlsUnavailable("smtp.example.com").message,
      VaultError.smtpDeliveryFailed("smtp.example.com:587").message,
      VaultError.imapOperationFailed("imap.example.com:993", "fetch").message,
      VaultError.websocketConnectFailed("wss://example.com/socket").message,
      VaultError.sftpOperationFailed(2).message,
      VaultError.dockerOperationFailed(125).message,
    ];
    for (const message of messages) {
      expect(message.toLowerCase()).not.toContain("password");
    }
  });
});
