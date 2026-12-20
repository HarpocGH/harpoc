import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode, recordOf } from "@harpoc/shared";
import { dropSecretsNameHmacConstraint, expectVaultError } from "@harpoc/test-utils";
import { createVaultKeys } from "../crypto/key-hierarchy.js";
import { SqliteStore } from "../storage/sqlite-store.js";
import { TIMES_NO_DATE_HOLDS, dateMillisRefusal } from "../__fixtures__/engine-seams.js";
import { SecretManager } from "./secret-manager.js";

let store: SqliteStore;
let manager: SecretManager;
let kek: Uint8Array;
let cachedKek: Uint8Array;

beforeAll(async () => {
  const keys = await createVaultKeys("test-password");
  cachedKek = keys.kek;
});

beforeEach(() => {
  store = new SqliteStore(":memory:");
  kek = cachedKek;
  manager = new SecretManager(store, kek);
});

afterEach(() => {
  store.close();
});

describe("createSecret", () => {
  it("creates a secret with a value (status: created)", async () => {
    const result = await manager.createSecret({
      name: "github-token",
      type: "api_key",
      value: new Uint8Array(Buffer.from("ghp_123456")),
    });

    expect(result.handle).toBe("secret://github-token");
    expect(result.status).toBe("created");
  });

  it("creates a pending secret without a value", async () => {
    const result = await manager.createSecret({
      name: "my-key",
      type: "api_key",
    });

    expect(result.status).toBe("pending");
    expect(result.handle).toBe("secret://my-key");
  });

  it("creates a secret with a project", async () => {
    const result = await manager.createSecret({
      name: "token",
      type: "api_key",
      project: "my-project",
      value: new Uint8Array(Buffer.from("val")),
    });

    expect(result.handle).toBe("secret://my-project/token");
  });

  it("rejects duplicate name+project", async () => {
    await manager.createSecret({
      name: "dup",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v1")),
    });

    await expectVaultError(
      () =>
        manager.createSecret({
          name: "dup",
          type: "api_key",
          value: new Uint8Array(Buffer.from("v2")),
        }),
      ErrorCode.DUPLICATE_SECRET,
    );
  });

  it("allows same name in different projects", async () => {
    await manager.createSecret({
      name: "token",
      type: "api_key",
      project: "proj-a",
      value: new Uint8Array(Buffer.from("v1")),
    });

    await expect(
      manager.createSecret({
        name: "token",
        type: "api_key",
        project: "proj-b",
        value: new Uint8Array(Buffer.from("v2")),
      }),
    ).resolves.not.toThrow();
  });

  it("rejects an invalid name before inserting any row", async () => {
    for (const name of ["bad.name", "has space", "a".repeat(256)]) {
      await expectVaultError(
        () =>
          manager.createSecret({
            name,
            type: "api_key",
            value: new Uint8Array(Buffer.from("v")),
          }),
        ErrorCode.INVALID_SECRET_NAME,
      );
    }

    // No phantom row: listing still works and shows nothing
    expect(manager.listSecrets()).toEqual([]);
  });

  it("rejects an invalid project before inserting any row", async () => {
    await expectVaultError(
      () =>
        manager.createSecret({
          name: "good-name",
          type: "api_key",
          project: "bad/project",
          value: new Uint8Array(Buffer.from("v")),
        }),
      ErrorCode.INVALID_PROJECT_NAME,
    );

    expect(manager.listSecrets()).toEqual([]);

    // The name is not squatted by a phantom row — a valid create succeeds
    const result = await manager.createSecret({
      name: "good-name",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    expect(result.handle).toBe("secret://good-name");
  });

  it("compile-time pin: onCommit answers undefined: a callback that answers undefined is taken, and an async function, whose promise the insert's transaction would not wait for, is refused", () => {
    const kept = (): Promise<unknown> =>
      manager.createSecret({ name: "sync-commit", type: "api_key" }, () => undefined);
    const call = (): Promise<unknown> =>
      manager.createSecret(
        { name: "async-commit", type: "api_key" },
        // @ts-expect-error an async onCommit answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});

describe("setSecretValue", () => {
  it("transitions pending secret to active", async () => {
    await manager.createSecret({ name: "pending-key", type: "api_key" });

    await manager.setSecretValue("secret://pending-key", new Uint8Array(Buffer.from("the-value")));

    const info = await manager.getSecretInfo("secret://pending-key");
    expect(info.status).toBe("active");
  });

  it("rejects setting value on active secret", async () => {
    await manager.createSecret({
      name: "active-key",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    const err = await expectVaultError(
      () => manager.setSecretValue("secret://active-key", new Uint8Array(Buffer.from("new"))),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toContain("not pending");
  });

  it("compile-time pin: onCommit answers undefined: a callback that answers undefined is taken, and an async function, whose promise the update's transaction would not wait for, is refused", () => {
    const kept = (): Promise<unknown> =>
      manager.setSecretValue("secret://sync-commit", new Uint8Array(1), () => undefined);
    const call = (): Promise<unknown> =>
      manager.setSecretValue(
        "secret://async-commit",
        new Uint8Array(1),
        // @ts-expect-error an async onCommit answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});

describe("getSecretInfo", () => {
  it("returns metadata without the value", async () => {
    await manager.createSecret({
      name: "info-test",
      type: "api_key",
      value: new Uint8Array(Buffer.from("secret")),
    });

    const info = await manager.getSecretInfo("secret://info-test");
    expect(info.name).toBe("info-test");
    expect(info.type).toBe("api_key");
    expect(info.status).toBe("active");
    expect(info.version).toBe(1);
    expect(info).not.toHaveProperty("ciphertext");
    expect(info).not.toHaveProperty("wrapped_dek");
  });
});

describe("getSecretValue", () => {
  it("decrypts and returns the secret value", async () => {
    await manager.createSecret({
      name: "decrypt-test",
      type: "api_key",
      value: new Uint8Array(Buffer.from("my-api-key-123")),
    });

    const value = await manager.getSecretValue("secret://decrypt-test");
    expect(Buffer.from(value).toString()).toBe("my-api-key-123");
  });

  it("throws for revoked secret", async () => {
    await manager.createSecret({
      name: "revoked",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.revokeSecret("secret://revoked");

    await expectVaultError(
      () => manager.getSecretValue("secret://revoked"),
      ErrorCode.SECRET_REVOKED,
    );
  });

  it("throws for pending secret", async () => {
    await manager.createSecret({ name: "pend", type: "api_key" });

    const err = await expectVaultError(
      () => manager.getSecretValue("secret://pend"),
      ErrorCode.SECRET_VALUE_REQUIRED,
    );
    expect(err.message).toContain("no value set");
  });
});

describe("listSecrets", () => {
  it("lists all secrets", async () => {
    await manager.createSecret({
      name: "a",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.createSecret({
      name: "b",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    const list = manager.listSecrets();
    expect(list.length).toBe(2);
  });

  it("filters by project", async () => {
    await manager.createSecret({
      name: "a",
      type: "api_key",
      project: "p1",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.createSecret({
      name: "b",
      type: "api_key",
      project: "p2",
      value: new Uint8Array(Buffer.from("v")),
    });

    const list = manager.listSecrets("p1");
    expect(list.length).toBe(1);
    expect(list[0]?.project).toBe("p1");
  });

  // An explicit empty project must not degrade to "no filter", which is the
  // widest possible result — that is how an empty `?project=` enumerated the
  // whole vault for a project-scoped token.
  it("treats an explicit empty project as a filter that matches nothing", async () => {
    await manager.createSecret({
      name: "a",
      type: "api_key",
      project: "p1",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.createSecret({
      name: "global",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    expect(manager.listSecrets("")).toEqual([]);
    // Negative control: absent still means "everything".
    expect(manager.listSecrets().length).toBe(2);
  });
});

describe("rotateSecret", () => {
  it("rotates with new DEK and increments version", async () => {
    await manager.createSecret({
      name: "rotate-me",
      type: "api_key",
      value: new Uint8Array(Buffer.from("old-value")),
    });

    await manager.rotateSecret("secret://rotate-me", new Uint8Array(Buffer.from("new-value")));

    const info = await manager.getSecretInfo("secret://rotate-me");
    expect(info.version).toBe(2);
    expect(info.rotatedAt).not.toBeNull();

    const value = await manager.getSecretValue("secret://rotate-me");
    expect(Buffer.from(value).toString()).toBe("new-value");
  });

  it("throws for revoked secret", async () => {
    await manager.createSecret({
      name: "rev",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.revokeSecret("secret://rev");

    await expectVaultError(
      () => manager.rotateSecret("secret://rev", new Uint8Array(Buffer.from("new"))),
      ErrorCode.SECRET_REVOKED,
    );
  });

  it("refuses an empty value with INVALID_INPUT and keeps the stored value at version 1", async () => {
    await manager.createSecret({
      name: "rotate-empty",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
    });

    const err = await expectVaultError(
      () => manager.rotateSecret("secret://rotate-empty", new Uint8Array(0)),
      ErrorCode.INVALID_INPUT,
    );
    expect(err.message).toBe("Secret secret://rotate-empty cannot be rotated to an empty value");

    const info = await manager.getSecretInfo("secret://rotate-empty");
    expect(info.version).toBe(1);
    expect(info.rotatedAt).toBeNull();
    const value = await manager.getSecretValue("secret://rotate-empty");
    expect(Buffer.from(value).toString()).toBe("S3CRET-TOKEN-xyz");
  });

  it("reports the resolved id before refusing an empty value and never reaches the commit", async () => {
    await manager.createSecret({
      name: "rotate-empty-id",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
    });
    const { id } = await manager.resolveHandle("secret://rotate-empty-id");
    const onCommit = vi.fn();
    const onResolved = vi.fn();

    await expectVaultError(
      () =>
        manager.rotateSecret("secret://rotate-empty-id", new Uint8Array(0), onCommit, onResolved),
      ErrorCode.INVALID_INPUT,
    );
    expect(onResolved.mock.calls).toEqual([[id]]);
    expect(onCommit).toHaveBeenCalledTimes(0);
  });

  it("an empty value for an unknown handle answers SECRET_NOT_FOUND: the handle resolves first", async () => {
    await expectVaultError(
      () => manager.rotateSecret("secret://no-such-secret", new Uint8Array(0)),
      ErrorCode.SECRET_NOT_FOUND,
    );
  });

  it("an empty value for a revoked secret answers INVALID_INPUT, not SECRET_REVOKED: the refusal precedes the usability check", async () => {
    await manager.createSecret({
      name: "rotate-empty-revoked",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
    });
    const { id } = await manager.resolveHandle("secret://rotate-empty-revoked");
    await manager.revokeSecret("secret://rotate-empty-revoked");
    const onCommit = vi.fn();
    const onResolved = vi.fn();

    await expectVaultError(
      () =>
        manager.rotateSecret(
          "secret://rotate-empty-revoked",
          new Uint8Array(0),
          onCommit,
          onResolved,
        ),
      ErrorCode.INVALID_INPUT,
    );
    expect(onResolved.mock.calls).toEqual([[id]]);
    expect(onCommit).toHaveBeenCalledTimes(0);
  });

  it("compile-time pin: onCommit answers undefined: a callback that answers undefined is taken, and an async function, whose promise the update's transaction would not wait for, is refused", () => {
    const kept = (): Promise<unknown> =>
      manager.rotateSecret("secret://sync-commit", new Uint8Array(1), () => undefined);
    const call = (): Promise<unknown> =>
      manager.rotateSecret(
        "secret://async-commit",
        new Uint8Array(1),
        // @ts-expect-error an async onCommit answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});

describe("revokeSecret", () => {
  it("sets status to revoked", async () => {
    await manager.createSecret({
      name: "revoke-me",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    await manager.revokeSecret("secret://revoke-me");

    const info = await manager.getSecretInfo("secret://revoke-me");
    expect(info.status).toBe("revoked");
  });

  it("throws when already revoked", async () => {
    await manager.createSecret({
      name: "already",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.revokeSecret("secret://already");

    await expectVaultError(
      () => manager.revokeSecret("secret://already"),
      ErrorCode.SECRET_REVOKED,
    );
  });

  it("compile-time pin: onCommit answers undefined: a callback that answers undefined is taken, and an async function, whose promise the update's transaction would not wait for, is refused", () => {
    const kept = (): Promise<unknown> =>
      manager.revokeSecret("secret://sync-commit", () => undefined);
    const call = (): Promise<unknown> =>
      manager.revokeSecret(
        "secret://async-commit",
        // @ts-expect-error an async onCommit answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});

describe("revokeResolved", () => {
  it("revokeResolved writes the status with its onCommit, and a throw there rolls it back", async () => {
    await manager.createSecret({
      name: "ends",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.createSecret({
      name: "stays",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    const ends = await manager.resolveHandle("secret://ends");
    const stays = await manager.resolveHandle("secret://stays");

    const seen: string[] = [];
    manager.revokeResolved(ends, (secretId) => {
      seen.push(secretId);
      store.setMeta("committed_with", secretId);
    });
    expect(seen).toEqual([ends.id]);
    expect(store.getSecret(ends.id)?.status).toBe("revoked");
    expect(store.getMeta("committed_with")).toBe(ends.id);

    expect(() =>
      manager.revokeResolved(stays, (secretId) => {
        store.setMeta("rolled_back", secretId);
        throw new Error("commit refused");
      }),
    ).toThrow("commit refused");
    expect(store.getSecret(stays.id)?.status).toBe("active");
    expect(store.getMeta("rolled_back")).toBeUndefined();

    manager.revokeResolved(stays);
    expect(store.getSecret(stays.id)?.status).toBe("revoked");
  });

  it("compile-time pin: onCommit answers undefined: a callback that answers undefined is taken, and an async function, whose promise the update's transaction would not wait for, is refused", () => {
    const kept = (secret: Parameters<SecretManager["revokeResolved"]>[0]): void =>
      manager.revokeResolved(secret, () => undefined);
    const call = (secret: Parameters<SecretManager["revokeResolved"]>[0]): void =>
      manager.revokeResolved(
        secret,
        // @ts-expect-error an async onCommit answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof call]).toEqual(["function", "function"]);
  });
});

describe("resolveHandle", () => {
  it("resolves a simple handle", async () => {
    await manager.createSecret({
      name: "test",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    const secret = await manager.resolveHandle("secret://test");
    expect(secret.id).toBeTruthy();
  });

  it("resolves a project-scoped handle", async () => {
    await manager.createSecret({
      name: "key",
      type: "api_key",
      project: "myproj",
      value: new Uint8Array(Buffer.from("v")),
    });

    const secret = await manager.resolveHandle("secret://myproj/key");
    expect(secret.project).toBe("myproj");
  });

  it("throws SECRET_NOT_FOUND for nonexistent handle", async () => {
    await expectVaultError(
      () => manager.resolveHandle("secret://nonexistent"),
      ErrorCode.SECRET_NOT_FOUND,
    );
  });

  it("throws INVALID_HANDLE for malformed handle", async () => {
    await expectVaultError(() => manager.resolveHandle("not-a-handle"), ErrorCode.INVALID_HANDLE);
  });

  it("resolves active secret when revoked secret has same name", async () => {
    // Create, then revoke
    await manager.createSecret({
      name: "reused-name",
      type: "api_key",
      value: new Uint8Array(Buffer.from("old")),
    });
    await manager.revokeSecret("secret://reused-name");

    // Create again with same name (allowed because old one is revoked)
    await manager.createSecret({
      name: "reused-name",
      type: "api_key",
      value: new Uint8Array(Buffer.from("new")),
    });

    // Should resolve to the active one, not throw AMBIGUOUS_HANDLE
    const secret = await manager.resolveHandle("secret://reused-name");
    expect(secret.status).toBe("active");

    const value = await manager.getSecretValue("secret://reused-name");
    expect(Buffer.from(value).toString()).toBe("new");
  });

  it("still resolves a single revoked secret", async () => {
    await manager.createSecret({
      name: "only-revoked",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    await manager.revokeSecret("secret://only-revoked");

    const secret = await manager.resolveHandle("secret://only-revoked");
    expect(secret.status).toBe("revoked");
  });

  it("resolves the single active secret among revoked same-name rows", async () => {
    await manager.createSecret({
      name: "ambig",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v1")),
    });
    await manager.revokeSecret("secret://ambig");

    await manager.createSecret({
      name: "ambig",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v2")),
    });
    await manager.revokeSecret("secret://ambig");

    await manager.createSecret({
      name: "ambig",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v3")),
    });

    // 2 revoked + 1 active = resolves to the active one, no ambiguity
    const secret = await manager.resolveHandle("secret://ambig");
    expect(secret.status).toBe("active");
  });

  it("throws AMBIGUOUS_HANDLE when multiple live rows share a name (guard behind the unique index)", async () => {
    // Since migration 009's partial unique index, two live same-name rows
    // cannot be produced through any supported path — the resolve-time guard
    // is defense in depth. Pin it by disabling the index and cloning the row
    // raw, the only way the state can arise (e.g. a hand-edited DB).
    await manager.createSecret({
      name: "truly-ambig",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v1")),
    });

    const db = (store as unknown as { db: import("better-sqlite3").Database }).db;
    db.exec("DROP INDEX idx_secrets_name_hmac_live");
    db.exec(
      "CREATE TEMPORARY TABLE clone AS SELECT * FROM secrets LIMIT 1;" +
        "UPDATE clone SET id = 'cloned-row-id';" +
        "INSERT INTO secrets SELECT * FROM clone;",
    );

    const err = await expectVaultError(
      () => manager.resolveHandle("secret://truly-ambig"),
      ErrorCode.AMBIGUOUS_HANDLE,
    );
    expect(recordOf(err) !== undefined).toBe(true);
    expect(err.message).toBe("Ambiguous handle: secret://truly-ambig");
  });
});

describe("multiple rotations", () => {
  it("increments version correctly through multiple rotations", async () => {
    await manager.createSecret({
      name: "multi-rot",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v1")),
    });

    await manager.rotateSecret("secret://multi-rot", new Uint8Array(Buffer.from("v2")));
    await manager.rotateSecret("secret://multi-rot", new Uint8Array(Buffer.from("v3")));
    await manager.rotateSecret("secret://multi-rot", new Uint8Array(Buffer.from("v4")));

    const info = await manager.getSecretInfo("secret://multi-rot");
    expect(info.version).toBe(4);

    const value = await manager.getSecretValue("secret://multi-rot");
    expect(Buffer.from(value).toString()).toBe("v4");
  });

  it("each rotation produces a fresh DEK (old ciphertext is overwritten)", async () => {
    await manager.createSecret({
      name: "dek-rot",
      type: "api_key",
      value: new Uint8Array(Buffer.from("initial")),
    });

    const valueBefore = await manager.getSecretValue("secret://dek-rot");
    expect(Buffer.from(valueBefore).toString()).toBe("initial");

    await manager.rotateSecret("secret://dek-rot", new Uint8Array(Buffer.from("rotated")));

    const valueAfter = await manager.getSecretValue("secret://dek-rot");
    expect(Buffer.from(valueAfter).toString()).toBe("rotated");
  });
});

describe("expiresAt handling", () => {
  it("stores expiresAt on creation", async () => {
    const expiresAt = Date.now() + 86400_000; // 24 hours from now
    await manager.createSecret({
      name: "expiring",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
      expiresAt,
    });

    const info = await manager.getSecretInfo("secret://expiring");
    expect(info.expiresAt).toBe(expiresAt);
  });

  it.each(TIMES_NO_DATE_HOLDS)(
    "refuses an expiresAt of %s INVALID_INPUT and stores nothing",
    async (_kind, expiresAt) => {
      const err = await expectVaultError(
        () =>
          manager.createSecret({
            name: "unheld-expiry",
            type: "api_key",
            value: new Uint8Array(Buffer.from("v")),
            expiresAt: expiresAt as number,
          }),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe(dateMillisRefusal("expiresAt"));
      expect(manager.listSecrets()).toEqual([]);
    },
  );

  it("takes null as no expiry, a past time and both ends of Date's range", async () => {
    const taken: [string, number | null][] = [
      ["no-expiry-null", null],
      ["past", 1],
      ["latest", 8_640_000_000_000_000],
      ["earliest", -8_640_000_000_000_000],
    ];
    for (const [name, expiresAt] of taken) {
      await manager.createSecret({
        name,
        type: "api_key",
        value: new Uint8Array(Buffer.from("v")),
        expiresAt: expiresAt as number,
      });
    }

    for (const [name, expiresAt] of taken) {
      expect((await manager.getSecretInfo(`secret://${name}`)).expiresAt).toBe(expiresAt);
    }
  });

  it("defaults expiresAt to null when not provided", async () => {
    await manager.createSecret({
      name: "no-expiry",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    const info = await manager.getSecretInfo("secret://no-expiry");
    expect(info.expiresAt).toBeNull();
  });

  it("lazy expiry: transitions to EXPIRED on access when expires_at is past", async () => {
    // Create secret with an expiry that is already in the past
    const pastExpiry = Date.now() - 1000;
    await manager.createSecret({
      name: "lazy-expire",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
      expiresAt: pastExpiry,
    });

    // Accessing the value should trigger expiry transition and throw
    await expectVaultError(
      () => manager.getSecretValue("secret://lazy-expire"),
      ErrorCode.SECRET_EXPIRED,
    );

    // Status should now be EXPIRED in the DB
    const info = await manager.getSecretInfo("secret://lazy-expire");
    expect(info.status).toBe("expired");
  });

  it("lazy expiry leaves a revoked secret past its expiry revoked in getSecretInfo and listSecrets", async () => {
    await manager.createSecret({
      name: "revoked-past",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
      expiresAt: Date.now() - 1000,
    });
    await manager.revokeSecret("secret://revoked-past");

    expect((await manager.getSecretInfo("secret://revoked-past")).status).toBe("revoked");
    expect(manager.listSecrets().map((s) => s.status)).toEqual(["revoked"]);
  });

  it("a value read of a revoked secret past its expiry answers SECRET_REVOKED and writes no EXPIRED status", async () => {
    const onLazyExpire = vi.fn();
    const watched = new SecretManager(store, kek, onLazyExpire);
    await watched.createSecret({
      name: "revoked-read",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
      expiresAt: Date.now() - 1000,
    });
    await watched.revokeSecret("secret://revoked-read");

    await expectVaultError(
      () => watched.getSecretValue("secret://revoked-read"),
      ErrorCode.SECRET_REVOKED,
    );
    expect((await watched.resolveHandle("secret://revoked-read")).status).toBe("revoked");
    expect(onLazyExpire).toHaveBeenCalledTimes(0);
  });

  it("rotateSecret on a revoked secret past its expiry answers SECRET_REVOKED", async () => {
    await manager.createSecret({
      name: "revoked-rotate",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
      expiresAt: Date.now() - 1000,
    });
    await manager.revokeSecret("secret://revoked-rotate");

    await expectVaultError(
      () =>
        manager.rotateSecret(
          "secret://revoked-rotate",
          new Uint8Array(Buffer.from("S3CRET-TOKEN-new")),
        ),
      ErrorCode.SECRET_REVOKED,
    );
    expect((await manager.resolveHandle("secret://revoked-rotate")).status).toBe("revoked");
  });

  it("an active secret past its expiry still transitions to EXPIRED once, through onLazyExpire", async () => {
    const onLazyExpire = vi.fn();
    const watched = new SecretManager(store, kek, onLazyExpire);
    await watched.createSecret({
      name: "active-past",
      type: "api_key",
      value: new Uint8Array(Buffer.from("S3CRET-TOKEN-xyz")),
      expiresAt: Date.now() - 1000,
    });
    const { id } = await watched.resolveHandle("secret://active-past");

    await expectVaultError(
      () => watched.getSecretValue("secret://active-past"),
      ErrorCode.SECRET_EXPIRED,
    );
    expect((await watched.resolveHandle("secret://active-past")).status).toBe("expired");
    expect(onLazyExpire.mock.calls).toEqual([[id, "secret://active-past"]]);
  });

  it("a pending secret past its expiry reads expired, and a value read expires it", async () => {
    const onLazyExpire = vi.fn();
    const watched = new SecretManager(store, kek, onLazyExpire);
    await watched.createSecret({
      name: "pending-past",
      type: "api_key",
      expiresAt: Date.now() - 1000,
    });
    const { id } = await watched.resolveHandle("secret://pending-past");

    expect((await watched.getSecretInfo("secret://pending-past")).status).toBe("expired");
    expect((await watched.resolveHandle("secret://pending-past")).status).toBe("pending");
    await expectVaultError(
      () => watched.getSecretValue("secret://pending-past"),
      ErrorCode.SECRET_EXPIRED,
    );
    expect((await watched.resolveHandle("secret://pending-past")).status).toBe("expired");
    expect(onLazyExpire.mock.calls).toEqual([[id, "secret://pending-past"]]);
  });

  it("compile-time pin: onLazyExpire answers undefined: a callback that answers undefined is taken, and an async function, whose promise the EXPIRED write's transaction would not wait for, is refused", () => {
    const kept = (): SecretManager => new SecretManager(store, kek, () => undefined);
    const make = (): SecretManager =>
      new SecretManager(
        store,
        kek,
        // @ts-expect-error an async onLazyExpire answers a promise, not undefined
        async () => undefined,
      );
    expect([typeof kept, typeof make]).toEqual(["function", "function"]);
  });
});

describe("rotateSecret on non-active secrets", () => {
  it("throws for pending secret", async () => {
    await manager.createSecret({ name: "pend-rot", type: "api_key" });

    await expectVaultError(
      () => manager.rotateSecret("secret://pend-rot", new Uint8Array(Buffer.from("val"))),
      ErrorCode.SECRET_VALUE_REQUIRED,
    );
  });
});

describe("secret info fields", () => {
  it("returns correct timestamps", async () => {
    const before = Date.now();

    await manager.createSecret({
      name: "ts-test",
      type: "oauth_token",
      project: "my-proj",
      value: new Uint8Array(Buffer.from("v")),
    });

    const after = Date.now();
    const info = await manager.getSecretInfo("secret://my-proj/ts-test");

    expect(info.type).toBe("oauth_token");
    expect(info.project).toBe("my-proj");
    expect(info.createdAt).toBeGreaterThanOrEqual(before);
    expect(info.createdAt).toBeLessThanOrEqual(after);
    expect(info.updatedAt).toBeGreaterThanOrEqual(before);
    expect(info.rotatedAt).toBeNull();
  });

  it("returns handle with project prefix in info", async () => {
    await manager.createSecret({
      name: "proj-key",
      type: "api_key",
      project: "backend",
      value: new Uint8Array(Buffer.from("v")),
    });

    const info = await manager.getSecretInfo("secret://backend/proj-key");
    expect(info.handle).toBe("secret://backend/proj-key");
  });
});

describe("name_hmac round-trip", () => {
  it("stores name_hmac on secret creation", async () => {
    await manager.createSecret({
      name: "hmac-test",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });

    // Verify name_hmac is stored by resolving the handle (uses HMAC lookup)
    const secret = await manager.resolveHandle("secret://hmac-test");
    expect(secret.name_hmac).toBeTruthy();
    expect(typeof secret.name_hmac).toBe("string");
  });

  it("refuses a row whose name_hmac is NULL as corrupted instead of backfilling it", async () => {
    await manager.createSecret({
      name: "nulled",
      type: "api_key",
      value: new Uint8Array(Buffer.from("v")),
    });
    dropSecretsNameHmacConstraint(store.db);
    store.db.exec("UPDATE secrets SET name_hmac = NULL");
    await expectVaultError(() => manager.listSecrets(), ErrorCode.VAULT_CORRUPTED);
  });
});
