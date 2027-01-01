import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AuditEventType,
  DEFAULT_SESSION_TTL_MS,
  ErrorCode,
  SESSION_SLIDE_INTERVAL_MS,
  VaultError,
  VaultState,
} from "@harpoc/shared";
import type { OAuthProviderConfig } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { elsewhere } from "./__fixtures__/caller-ends.js";
import { slideSettled } from "./__fixtures__/engine-seams.js";
import { readRow, useOAuthEngine } from "./__fixtures__/oauth-engine.js";
import type { VaultEngine } from "./vault-engine.js";

/**
 * `auditOAuthFlowFailure`: the one row of a flow that ended outside the engine, as its manager
 * reports it. It judges nothing, holds no session open and names where the flow stood.
 */

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const ctx = useOAuthEngine();
const opened: VaultEngine[] = [];

afterEach(async () => {
  vi.useRealTimers();
  for (const engine of opened.splice(0)) await engine.destroy();
});

const startFlow = (asks: Partial<OAuthProviderConfig> = {}) =>
  ctx.engine.createOAuthSecret("gh", {
    provider: "github",
    grant_type: "authorization_code",
    token_endpoint: ctx.tokenEndpoint,
    auth_endpoint: "https://github.com/login/oauth/authorize",
    client_id: "operator-cid",
    ...asks,
  });

/** Counted in the file: a sealed engine answers no query, and a query writes a row. */
const trailLength = (): number =>
  (readRow(ctx.dbPath, "SELECT COUNT(*) AS n FROM audit_log") as { n: number }).n;

const callbackRows = (secretId: string) =>
  ctx.engine
    .queryAudit({ secretId, eventType: AuditEventType.OAUTH_CALLBACK })
    .map(({ success, principal_type, principal_id, detail }) => ({
      success,
      principal_type,
      principal_id,
      detail,
    }));

const failedRow = (detail: Record<string, unknown>) => ({
  success: false,
  principal_type: null,
  principal_id: null,
  detail,
});

describe("auditOAuthFlowFailure — one failed oauth.callback row", () => {
  it.each(["start", "callback", "exchange", "device_start", "poll"] as const)(
    "%s: the secret's status, the action and the error's code, without a principal, written in the call's own turn",
    async (action) => {
      const { secretId } = await startFlow();
      const before = trailLength();

      const answer = ctx.engine.auditOAuthFlowFailure(
        secretId,
        action,
        VaultError.oauthTokenExchangeFailed("zq-foreign-text"),
      );

      expect([answer, trailLength() - before]).toEqual([undefined, 1]);
      expect(callbackRows(secretId)).toEqual([
        failedRow({ status: "pending", action, error: ErrorCode.OAUTH_TOKEN_EXCHANGE_FAILED }),
      ]);
    },
  );

  it.each([
    {
      what: "an Error with a code of its own",
      error: Object.assign(new Error("zq"), { code: "E" }),
    },
    { what: "undefined", error: undefined },
  ])("an error that is no VaultError is INTERNAL_ERROR: $what", async ({ error }) => {
    const { secretId } = await startFlow();

    ctx.engine.auditOAuthFlowFailure(secretId, "start", error);

    expect(callbackRows(secretId)).toEqual([
      failedRow({ status: "pending", action: "start", error: ErrorCode.INTERNAL_ERROR }),
    ]);
  });

  it("the status is the one the store holds now, another process's revoke included, and a requirement leaves no flag", async () => {
    const { secretId } = await startFlow({ pq_key_exchange: true });
    await (await elsewhere(ctx.engine, opened)).revokeSecret("secret://gh");

    ctx.engine.auditOAuthFlowFailure(secretId, "poll", VaultError.oauthCallbackTimeout());

    expect(callbackRows(secretId)).toEqual([
      failedRow({ status: "revoked", action: "poll", error: ErrorCode.OAUTH_CALLBACK_TIMEOUT }),
    ]);
  });

  it("a secret that is gone leaves the status out", () => {
    ctx.engine.auditOAuthFlowFailure("no-such-id", "exchange", VaultError.secretNotFound());

    expect(callbackRows("no-such-id")).toEqual([
      failedRow({ action: "exchange", error: ErrorCode.SECRET_NOT_FOUND }),
    ]);
  });
});

describe("auditOAuthFlowFailure — the session", () => {
  it("a sealed vault is VAULT_LOCKED, with no row", async () => {
    const { secretId } = await startFlow();
    await ctx.engine.lock();
    const before = trailLength();

    await expectVaultError(
      () => ctx.engine.auditOAuthFlowFailure(secretId, "poll", VaultError.oauthCallbackTimeout()),
      ErrorCode.VAULT_LOCKED,
    );

    expect(trailLength()).toBe(before);
  });

  it("the row slides no file session, and behind its expiry the call seals the engine and writes none", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { secretId } = await startFlow();
    const expiry = (): number =>
      (
        JSON.parse(readFileSync(join(dirname(ctx.dbPath), "session.json"), "utf8")) as {
          expires_at: number;
        }
      ).expires_at;
    const fail = (): void => {
      ctx.engine.auditOAuthFlowFailure(secretId, "callback", VaultError.oauthCallbackTimeout());
    };
    await slideSettled(ctx.engine);
    const [before, trail] = [expiry(), trailLength()];

    vi.setSystemTime(Date.now() + 2 * SESSION_SLIDE_INTERVAL_MS);
    fail();
    await slideSettled(ctx.engine);
    expect([expiry(), trailLength()]).toEqual([before, trail + 1]);

    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS);
    await expectVaultError(fail, ErrorCode.VAULT_LOCKED);
    expect(ctx.engine.getState()).toBe(VaultState.SEALED);
    expect(trailLength()).toBe(trail + 1);
  });
});
