import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode, PrincipalType, SecretStatus } from "@harpoc/shared";
import type { CallerContext, OAuthProviderConfig } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { makeApiKey, storeOf } from "./__fixtures__/engine-seams.js";
import { readRow, runSql, useOAuthEngine } from "./__fixtures__/oauth-engine.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import type { SqliteStore } from "./storage/sqlite-store.js";
import { VaultEngine } from "./vault-engine.js";

/**
 * `completeOAuthFlow` completes a PENDING secret
 * only, and only for the start that wrote its flow's row. A late completion
 * must not revive a revoked secret, overwrite an ACTIVE one, move an EXPIRED
 * one back to ACTIVE or fill the row of a later start, and every refusal is a
 * failed `oauth.callback` row.
 * A restart replaces the row of a PENDING secret only, the mirror of it: what
 * another process completed or revoked meanwhile stays as that process left it.
 */

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const ctx = useOAuthEngine();

function config(): OAuthProviderConfig {
  return {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: ctx.tokenEndpoint,
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "operator-cid",
    client_secret: "S3CRET-TOKEN-operator",
  };
}

function restartConfig(): OAuthProviderConfig {
  return {
    ...config(),
    provider: "custom",
    token_endpoint: `${ctx.tokenEndpoint}/restart`,
    client_id: "restart-cid",
    client_secret: "S3CRET-TOKEN-restart",
  };
}

function stored(secretId: string): unknown {
  return readRow(
    ctx.dbPath,
    `SELECT s.status, o.access_token_encrypted IS NOT NULL AS has_access,
            o.refresh_token_encrypted IS NOT NULL AS has_refresh
       FROM secrets s JOIN oauth_tokens o ON o.secret_id = s.id WHERE s.id = ?`,
    secretId,
  );
}

function callbackRows(secretId: string): ReturnType<typeof ctx.engine.queryAudit> {
  return ctx.engine
    .queryAudit({ eventType: AuditEventType.OAUTH_CALLBACK })
    .filter((r) => r.secret_id === secretId);
}

function record(secretId: string): unknown {
  return readRow(
    ctx.dbPath,
    "SELECT s.status, o.* FROM secrets s JOIN oauth_tokens o ON o.secret_id = s.id WHERE s.id = ?",
    secretId,
  );
}

let other: VaultEngine | undefined;

afterEach(async () => {
  await other?.destroy();
  other = undefined;
});

async function secondEngine(): Promise<VaultEngine> {
  other = new VaultEngine({
    dbPath: ctx.dbPath,
    sessionPath: join(dirname(ctx.dbPath), "session.json"),
  });
  await expect(other.loadSession()).resolves.toBe(true);
  return other;
}

/** A revoke and a restart wait before their transaction, which a synchronous gap cannot. */
async function heldCommit(
  engine: VaultEngine,
  nth: number,
  start: () => Promise<unknown>,
): Promise<() => unknown> {
  const store = storeOf(engine);
  const transaction = store.transaction.bind(store);
  const held: (() => unknown)[] = [];
  const spy = vi.spyOn(store, "transaction");
  for (let i = 1; i < nth; i++) spy.mockImplementationOnce(transaction);
  spy.mockImplementationOnce((run) => {
    held.push(run);
    return undefined;
  });
  await start();
  expect(held).toHaveLength(1);
  return () => transaction(held[0] as () => unknown);
}

describe("completeOAuthFlow — only a PENDING secret completes", () => {
  it("a revoked secret's completion is refused SECRET_REVOKED; it stays revoked with no token stored", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.revokeSecret("secret://gh");

    const err = await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-late",
          "S3CRET-TOKEN-rt",
          undefined,
          flowMark,
        ),
      ErrorCode.SECRET_REVOKED,
    );

    expect(err.message).toBe("Secret revoked");
    expect(stored(secretId)).toEqual({ status: "revoked", has_access: 0, has_refresh: 0 });
  });

  it("the refused completion writes one failed oauth.callback row naming the error and the status", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.revokeSecret("secret://gh");

    await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(secretId, "S3CRET-TOKEN-late", undefined, undefined, flowMark),
      ErrorCode.SECRET_REVOKED,
    );

    const rows = callbackRows(secretId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.principal_id).toBeNull();
    expect(rows[0]?.detail).toEqual({ status: "revoked", error: ErrorCode.SECRET_REVOKED });
  });

  it("a late completion after the name was re-created is SECRET_REVOKED with one failed row — no raw constraint error — and the new secret stays pending", async () => {
    const first = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.revokeSecret("secret://gh");
    const second = await ctx.engine.createOAuthSecret("gh", config());

    await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          first.secretId,
          "S3CRET-TOKEN-late",
          undefined,
          undefined,
          first.flowMark,
        ),
      ErrorCode.SECRET_REVOKED,
    );

    expect(callbackRows(first.secretId)).toHaveLength(1);
    expect(stored(first.secretId)).toMatchObject({ status: "revoked", has_access: 0 });
    expect(stored(second.secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
  });

  it("a second completion of an ACTIVE secret is OAUTH_FLOW_FAILED and keeps the first tokens", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.completeOAuthFlow(
      secretId,
      "S3CRET-TOKEN-first",
      "S3CRET-TOKEN-rt1",
      undefined,
      flowMark,
    );

    const err = await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-second",
          undefined,
          undefined,
          flowMark,
        ),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe("OAuth flow failed: the secret is no longer pending");
    expect(await ctx.engine["getOAuthAccessToken"](secretId)).toBe("S3CRET-TOKEN-first");
    const rows = callbackRows(secretId);
    expect(rows.map((r) => r.success)).toEqual([false, true]);
    expect(rows[0]?.detail).toEqual({ status: "active", error: ErrorCode.OAUTH_FLOW_FAILED });
  });

  it("an EXPIRED secret's completion is OAUTH_FLOW_FAILED and it stays expired", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.completeOAuthFlow(
      secretId,
      "S3CRET-TOKEN-first",
      undefined,
      undefined,
      flowMark,
    );
    runSql(
      ctx.dbPath,
      "UPDATE secrets SET expires_at = ? WHERE id = ?",
      Date.now() - 1000,
      secretId,
    );
    await expectVaultError(
      () => ctx.engine["getOAuthAccessToken"](secretId),
      ErrorCode.SECRET_EXPIRED,
    );

    await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(secretId, "S3CRET-TOKEN-late", undefined, undefined, flowMark),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(stored(secretId)).toMatchObject({ status: "expired" });
    expect(callbackRows(secretId)[0]?.detail).toEqual({
      status: "expired",
      error: ErrorCode.OAUTH_FLOW_FAILED,
    });
  });

  it("an unknown secret id is refused SECRET_NOT_FOUND and audited as a failed oauth.callback", async () => {
    await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          "no-such-id",
          "S3CRET-TOKEN-late",
          undefined,
          undefined,
          "no-such-mark",
        ),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const rows = callbackRows("no-such-id");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail).toEqual({ error: ErrorCode.SECRET_NOT_FOUND });
  });

  it("a refused completion is audited before its first yield, like the success row", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.revokeSecret("secret://gh");

    const completion = ctx.engine.completeOAuthFlow(
      secretId,
      "S3CRET-TOKEN-late",
      undefined,
      undefined,
      flowMark,
    );
    expect(callbackRows(secretId)).toHaveLength(1);
    await expect(completion).rejects.toMatchObject({ code: ErrorCode.SECRET_REVOKED });
  });
});

describe("completeOAuthFlow — what a second engine on the same file commits before its write", () => {
  /** A completion waits for nothing between its test and its transaction, so `commit` is synchronous. */
  function beforeTheWrite(secretId: string, commit: () => unknown): unknown[] {
    const store = storeOf(ctx.engine);
    const transaction = store.transaction.bind(store);
    const left: unknown[] = [];
    vi.spyOn(store, "transaction").mockImplementationOnce((run) => {
      commit();
      left.push(record(secretId));
      return transaction(run);
    });
    return left;
  }

  it("a revoke that commits between a completion's test and its write, from a second engine on the same file, refuses it", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    const revoking = await secondEngine();
    const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
    const left = beforeTheWrite(secretId, revoke);

    const err = await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-late",
          "S3CRET-TOKEN-rt",
          undefined,
          flowMark,
        ),
      ErrorCode.SECRET_REVOKED,
    );

    expect(err.message).toBe("Secret revoked");
    expect(stored(secretId)).toEqual({ status: "revoked", has_access: 0, has_refresh: 0 });
    expect([record(secretId)]).toEqual(left);
    expect(callbackRows(secretId).map(({ success, detail }) => ({ success, detail }))).toEqual([
      { success: false, detail: { status: "revoked", error: ErrorCode.SECRET_REVOKED } },
    ]);
    expect(
      ctx.engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_REVOKE }),
    ).toHaveLength(1);
    expect(ctx.engine.verifyAuditChain().valid).toBe(true);
  });

  it("a completion that another engine commits first keeps its tokens", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    const completing = await secondEngine();
    let first: Promise<void> | undefined;
    const left = beforeTheWrite(secretId, () => {
      first = completing.completeOAuthFlow(
        secretId,
        "S3CRET-TOKEN-first",
        "S3CRET-TOKEN-rt1",
        undefined,
        flowMark,
      );
    });

    const err = await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-second",
          "S3CRET-TOKEN-rt2",
          undefined,
          flowMark,
        ),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    await first;
    expect(err.message).toBe("OAuth flow failed: the secret is no longer pending");
    expect(await ctx.engine["getOAuthAccessToken"](secretId)).toBe("S3CRET-TOKEN-first");
    expect([record(secretId)]).toEqual(left);
    expect(callbackRows(secretId).map(({ success, detail }) => ({ success, detail }))).toEqual([
      { success: false, detail: { status: "active", error: ErrorCode.OAUTH_FLOW_FAILED } },
      { success: true, detail: { has_refresh_token: true, expires_at: null } },
    ]);
    expect(ctx.engine.verifyAuditChain().valid).toBe(true);
  });

  it("a restart of the flow that another engine commits first refuses the completion, and the restarted flow completes", async () => {
    const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
    const restarting = await secondEngine();
    // The first transaction is the creation that the taken name refuses.
    const restart = await heldCommit(restarting, 2, () =>
      restarting.createOAuthSecret("gh", config()),
    );
    // The held start has answered before its transaction runs: its mark is in what the transaction hands it.
    let restartMark = "";
    const left = beforeTheWrite(secretId, () => {
      restartMark = (restart() as { flowMark: string }).flowMark;
    });

    const err = await expectVaultError(
      () =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-late",
          "S3CRET-TOKEN-rt",
          undefined,
          flowMark,
        ),
      ErrorCode.OAUTH_FLOW_FAILED,
    );

    expect(err.message).toBe("OAuth flow failed: OAuth flow superseded");
    expect(stored(secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
    expect([record(secretId)]).toEqual(left);
    expect(callbackRows(secretId).map(({ success, detail }) => ({ success, detail }))).toEqual([
      { success: false, detail: { status: "pending", error: ErrorCode.OAUTH_FLOW_FAILED } },
    ]);
    expect(ctx.engine.verifyAuditChain().valid).toBe(true);

    await restarting.completeOAuthFlow(
      secretId,
      "S3CRET-TOKEN-restarted",
      undefined,
      undefined,
      restartMark,
    );
    expect(await ctx.engine["getOAuthAccessToken"](secretId)).toBe("S3CRET-TOKEN-restarted");
  });

  it.each([
    {
      gone: "secret",
      remove: (engine: VaultEngine, id: string) => storeOf(engine).deleteSecret(id),
      code: ErrorCode.SECRET_NOT_FOUND,
      status: undefined,
    },
    {
      gone: "flow row",
      remove: (engine: VaultEngine, id: string) => storeOf(engine).deleteOAuthToken(id),
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
      status: "pending",
    },
  ])(
    "a completion whose $gone goes before its write is refused $code, as one that begins without it",
    async ({ remove, code, status }) => {
      const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
      const removing = await secondEngine();
      const removed: boolean[] = [];
      beforeTheWrite(secretId, () => removed.push(remove(removing, secretId)));
      const complete = (): Promise<void> =>
        ctx.engine.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-late",
          "S3CRET-TOKEN-rt",
          undefined,
          flowMark,
        );

      const inside = await expectVaultError(complete, code);
      const before = await expectVaultError(complete, code);

      expect(removed).toEqual([true]);
      expect(inside.message).toBe(before.message);
      expect(storeOf(ctx.engine).getSecret(secretId)?.status).toBe(status);
      const refused = {
        success: false,
        detail: { ...(status === undefined ? {} : { status }), error: code },
      };
      expect(callbackRows(secretId).map(({ success, detail }) => ({ success, detail }))).toEqual([
        refused,
        refused,
      ]);
    },
  );

  it.each<{
    state: string;
    reach: (store: SqliteStore, id: string) => unknown;
    code: ErrorCode;
    message: string;
  }>([
    {
      state: "revoked",
      reach: (store, id) => store.updateSecret(id, { status: SecretStatus.REVOKED }),
      code: ErrorCode.SECRET_REVOKED,
      message: "Secret revoked",
    },
    {
      state: "active",
      reach: (store, id) => store.updateSecret(id, { status: SecretStatus.ACTIVE }),
      code: ErrorCode.OAUTH_FLOW_FAILED,
      message: "OAuth flow failed: the secret is no longer pending",
    },
    {
      state: "gone",
      reach: (store, id) => store.deleteSecret(id),
      code: ErrorCode.SECRET_NOT_FOUND,
      message: "Secret not found",
    },
    {
      state: "without its flow row",
      reach: (store, id) => store.deleteOAuthToken(id),
      code: ErrorCode.OAUTH_NOT_CONFIGURED,
      message: "OAuth not configured for secret",
    },
  ])(
    "a completion whose mark is not the row's and whose secret is $state by its write is refused for that state: $code",
    async ({ reach, code, message }) => {
      const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
      const another = await ctx.engine.createOAuthSecret("gl", config());
      const reaching = storeOf(await secondEngine());
      beforeTheWrite(secretId, () => reach(reaching, secretId));

      const err = await expectVaultError(
        () =>
          ctx.engine.completeOAuthFlow(
            secretId,
            "S3CRET-TOKEN-late",
            undefined,
            undefined,
            another.flowMark,
          ),
        code,
      );

      expect(err.message).toBe(message);
      expect(callbackRows(secretId).map(({ success, detail }) => [success, detail?.error])).toEqual(
        [[false, code]],
      );
    },
  );
});

describe("completeOAuthFlow — the mark names the start it completes", () => {
  it.each([
    { through: "the same engine", restarter: () => Promise.resolve(ctx.engine) },
    { through: "a second engine on the same database", restarter: secondEngine },
  ])(
    "a completion of a flow that was restarted before it is refused, and the restarted row is as its start left it ($through)",
    async ({ restarter }) => {
      const first = await ctx.engine.createOAuthSecret("gh", config());
      const second = await (await restarter()).createOAuthSecret("gh", restartConfig());
      expect(second.secretId).toBe(first.secretId);
      const left = record(first.secretId);

      const err = await expectVaultError(
        () =>
          ctx.engine.completeOAuthFlow(
            first.secretId,
            "S3CRET-TOKEN-late",
            "S3CRET-TOKEN-rt",
            undefined,
            first.flowMark,
          ),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expect(err.message).toBe("OAuth flow failed: OAuth flow superseded");
      expect(stored(first.secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
      expect(left).toMatchObject({
        provider: "custom",
        token_endpoint: `${ctx.tokenEndpoint}/restart`,
      });
      expect(record(first.secretId)).toEqual(left);
      expect(
        callbackRows(first.secretId).map(({ success, detail }) => ({ success, detail })),
      ).toEqual([
        { success: false, detail: { status: "pending", error: ErrorCode.OAUTH_FLOW_FAILED } },
      ]);
      expect(ctx.engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it.each([
    { through: "the same engine", restarter: () => Promise.resolve(ctx.engine) },
    { through: "a second engine on the same database", restarter: secondEngine },
  ])("the restarted flow completes with its own mark ($through)", async ({ restarter }) => {
    await ctx.engine.createOAuthSecret("gh", config());
    const { secretId, flowMark } = await (
      await restarter()
    ).createOAuthSecret("gh", restartConfig());

    await ctx.engine.completeOAuthFlow(
      secretId,
      "S3CRET-TOKEN-restarted",
      "S3CRET-TOKEN-rt",
      undefined,
      flowMark,
    );

    expect(stored(secretId)).toEqual({ status: "active", has_access: 1, has_refresh: 1 });
    expect(await ctx.engine["getOAuthAccessToken"](secretId)).toBe("S3CRET-TOKEN-restarted");
    expect(callbackRows(secretId).map((r) => r.success)).toEqual([true]);
  });

  it.each<{ what: string; markOf: (own: string, anothers: string) => unknown }>([
    { what: "another secret's flow", markOf: (_own, anothers) => anothers },
    { what: "empty", markOf: () => "" },
    { what: "its own cut by a character", markOf: (own) => own.slice(0, -1) },
    { what: "its own padded", markOf: (own) => `${own}=` },
    { what: "as many letters of two bytes each", markOf: (own) => "\u00e9".repeat(own.length) },
    { what: "none, from a caller without the types", markOf: () => undefined },
  ])(
    "a mark of another secret's flow, an empty one and a malformed one are refused in the same words ($what)",
    async ({ markOf }) => {
      const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
      const another = await ctx.engine.createOAuthSecret("gl", config());
      const left = record(secretId);

      const err = await expectVaultError(
        () =>
          ctx.engine.completeOAuthFlow(
            secretId,
            "S3CRET-TOKEN-late",
            "S3CRET-TOKEN-rt",
            undefined,
            markOf(flowMark, another.flowMark) as string,
          ),
        ErrorCode.OAUTH_FLOW_FAILED,
      );

      expect(err.message).toBe("OAuth flow failed: OAuth flow superseded");
      expect(record(secretId)).toEqual(left);
      expect(callbackRows(secretId).map(({ success, detail }) => ({ success, detail }))).toEqual([
        { success: false, detail: { status: "pending", error: ErrorCode.OAUTH_FLOW_FAILED } },
      ]);
    },
  );
});

describe("createOAuthSecret — a restart replaces the flow of a PENDING secret only", () => {
  /**
   * A restart's first transaction is the creation that the taken name refuses, its test comes behind it.
   * `anew` lands before the second creation.
   */
  function whileRestarting(
    gap: "its test" | "its write",
    secretId: string,
    commit: () => unknown,
    anew: () => unknown = () => undefined,
  ): unknown[] {
    const store = storeOf(ctx.engine);
    const transaction = store.transaction.bind(store);
    const left: unknown[] = [];
    const land = (): void => {
      commit();
      left.push(record(secretId));
    };
    const spy = vi.spyOn(store, "transaction");
    if (gap === "its test") {
      spy.mockImplementationOnce((run) => {
        try {
          return transaction(run);
        } finally {
          land();
        }
      });
    } else {
      spy.mockImplementationOnce(transaction).mockImplementationOnce((run) => {
        land();
        return transaction(run);
      });
    }
    spy.mockImplementationOnce((run) => {
      anew();
      return transaction(run);
    });
    return left;
  }

  async function refusedRestart(caller?: CallerContext): Promise<void> {
    const err = await expectVaultError(
      () => ctx.engine.createOAuthSecret("gh", restartConfig(), undefined, caller),
      ErrorCode.DUPLICATE_SECRET,
    );
    expect(err.message).toBe("Secret already exists: gh");
  }

  /**
   * The failed row names the secret once the restart had resolved it, as its other late failures do;
   * a second creation's names none.
   */
  function refusedRow(secretId: string | null, error = ErrorCode.DUPLICATE_SECRET): unknown {
    return {
      success: false,
      secret_id: secretId,
      detail: {
        name: "gh",
        provider: "custom",
        grant_type: "authorization_code",
        error,
      },
    };
  }

  function createdRow(secretId: string): unknown {
    return {
      success: true,
      secret_id: secretId,
      detail: {
        handle: "secret://gh",
        provider: "custom",
        grant_type: "authorization_code",
      },
    };
  }

  const WITHOUT_ROTATE: CallerContext = {
    principal_type: PrincipalType.AGENT,
    principal_id: "mallory",
    interface: "rest",
  };

  function authorizeRows(): unknown[] {
    return ctx.engine
      .queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE })
      .map(({ success, secret_id, detail }) => ({ success, secret_id, detail }));
  }

  it.each(["its test", "its write"] as const)(
    "a completion that another engine commits ahead of a restart, before %s, keeps its tokens, and the restart is refused",
    async (gap) => {
      const { secretId, flowMark } = await ctx.engine.createOAuthSecret("gh", config());
      const completing = await secondEngine();
      let completion: Promise<void> | undefined;
      const left = whileRestarting(gap, secretId, () => {
        completion = completing.completeOAuthFlow(
          secretId,
          "S3CRET-TOKEN-first",
          "S3CRET-TOKEN-rt1",
          undefined,
          flowMark,
        );
      });

      await refusedRestart();

      await completion;
      expect(stored(secretId)).toEqual({ status: "active", has_access: 1, has_refresh: 1 });
      expect([record(secretId)]).toEqual(left);
      expect(await ctx.engine["getOAuthAccessToken"](secretId)).toBe("S3CRET-TOKEN-first");
      expect(authorizeRows()).toEqual([
        refusedRow(gap === "its write" ? secretId : null),
        expect.objectContaining({ success: true, secret_id: secretId }),
      ]);
      expect(ctx.engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it.each(["its test", "its write"] as const)(
    "a revoke that another engine commits ahead of a restart, before %s, is not undone, and the restart makes a new secret",
    async (gap) => {
      const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
      const revoking = await secondEngine();
      const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
      const left = whileRestarting(gap, secretId, revoke);

      const fresh = await ctx.engine.createOAuthSecret("gh", restartConfig());

      expect(fresh.secretId === secretId).toBe(false);
      expect(stored(fresh.secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
      expect(stored(secretId)).toEqual({ status: "revoked", has_access: 0, has_refresh: 0 });
      expect([record(secretId)]).toEqual(left);
      expect(authorizeRows()).toEqual([
        createdRow(fresh.secretId),
        expect.objectContaining({ success: true, secret_id: secretId }),
      ]);
      expect(ctx.engine.verifyAuditChain().valid).toBe(true);

      await ctx.engine.completeOAuthFlow(
        fresh.secretId,
        "S3CRET-TOKEN-fresh",
        undefined,
        undefined,
        fresh.flowMark,
      );
      expect(await ctx.engine["getOAuthAccessToken"](fresh.secretId)).toBe("S3CRET-TOKEN-fresh");
    },
  );

  it.each([
    {
      holder: "a flow, an earlier one revoked too",
      hold: async () => {
        await ctx.engine.createOAuthSecret("gh", config());
        await ctx.engine.revokeSecret("secret://gh");
        return (await ctx.engine.createOAuthSecret("gh", config())).secretId;
      },
    },
    { holder: "an API key", hold: () => makeApiKey(ctx.engine, "gh") },
  ])(
    "a creation whose taken name another engine frees by a revoke before its test makes a new secret ($holder)",
    async ({ hold }) => {
      const secretId = await hold();
      const revoking = await secondEngine();
      const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
      whileRestarting("its test", secretId, revoke);

      const fresh = await ctx.engine.createOAuthSecret("gh", restartConfig());

      expect(stored(fresh.secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
      expect(storeOf(ctx.engine).getSecret(secretId)?.status).toBe(SecretStatus.REVOKED);
      expect(authorizeRows()[0]).toEqual(createdRow(fresh.secretId));
    },
  );

  it("a caller without rotate on the secret gets a new one, under his own name, where the revoke lands before the restart's test", async () => {
    const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
    const revoking = await secondEngine();
    const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
    const left = whileRestarting("its test", secretId, revoke);

    const fresh = await ctx.engine.createOAuthSecret(
      "gh",
      restartConfig(),
      undefined,
      WITHOUT_ROTATE,
    );

    expect(fresh.secretId === secretId).toBe(false);
    expect(stored(fresh.secretId)).toEqual({ status: "pending", has_access: 0, has_refresh: 0 });
    expect([record(secretId)]).toEqual(left);
    expect(stored(secretId)).toMatchObject({ status: "revoked" });
    const rows = ctx.engine.queryAudit({ eventType: AuditEventType.OAUTH_AUTHORIZE });
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      success: true,
      secret_id: fresh.secretId,
      principal_type: PrincipalType.AGENT,
      principal_id: "mallory",
    });
    expect(rows[0]?.detail).toEqual({
      handle: "secret://gh",
      provider: "custom",
      grant_type: "authorization_code",
      interface: "rest",
    });
  });

  it.each(["its test", "its write"] as const)(
    "a flow that another engine starts under the name a revoke before %s has freed stays as it began, and the restart is refused",
    async (gap) => {
      const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
      const first = await secondEngine();
      const revoke = await heldCommit(first, 1, () => first.revokeSecret("secret://gh"));
      const create = await heldCommit(first, 1, () => first.createOAuthSecret("gh", config()));
      whileRestarting(gap, secretId, revoke, create);

      await refusedRestart();

      const taken = await ctx.engine.resolveSecretId("secret://gh");
      expect(taken === secretId).toBe(false);
      expect(record(taken)).toMatchObject({
        status: "pending",
        provider: "github",
        token_endpoint: ctx.tokenEndpoint,
      });
      expect(authorizeRows()).toEqual([
        refusedRow(null),
        expect.objectContaining({ success: true, secret_id: taken }),
        expect.objectContaining({ success: true, secret_id: secretId }),
      ]);
      expect(ctx.engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it.each(["its test", "its write"] as const)(
    "a new secret behind a revoke before %s whose row cannot be written is not stored, and the failed row names no secret",
    async (gap) => {
      const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
      const revoking = await secondEngine();
      const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
      whileRestarting(gap, secretId, revoke, () => {
        vi.spyOn(storeOf(ctx.engine), "insertAuditEvent").mockImplementationOnce(() => {
          throw new Error("audit unavailable");
        });
      });

      await expectUnwritten(() => ctx.engine.createOAuthSecret("gh", restartConfig()));

      expect(readRow(ctx.dbPath, "SELECT COUNT(*) AS held FROM secrets")).toEqual({ held: 1 });
      expect(authorizeRows()).toEqual([
        refusedRow(null, ErrorCode.INTERNAL_ERROR),
        expect.objectContaining({ success: true, secret_id: secretId }),
      ]);
      expect(ctx.engine.verifyAuditChain().valid).toBe(true);
    },
  );

  it("a restart refused at its rotate gate stays refused where another engine revokes the secret right behind that refusal", async () => {
    const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
    const revoking = await secondEngine();
    const revoke = await heldCommit(revoking, 1, () => revoking.revokeSecret("secret://gh"));
    const left = whileRestarting("its write", secretId, revoke);

    await refusedRestart(WITHOUT_ROTATE);

    expect(left).toHaveLength(1);
    expect(stored(secretId)).toMatchObject({ status: "revoked" });
    expect(readRow(ctx.dbPath, "SELECT COUNT(*) AS held FROM secrets")).toEqual({ held: 1 });
    expect(authorizeRows()).toEqual([
      {
        success: false,
        secret_id: secretId,
        detail: {
          name: "gh",
          provider: "custom",
          grant_type: "authorization_code",
          required_permission: "rotate",
          error: ErrorCode.ACCESS_DENIED,
          interface: "rest",
        },
      },
      expect.objectContaining({ success: true, secret_id: secretId }),
    ]);
  });
});
