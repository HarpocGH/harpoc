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
import type { OAuthProviderConfig, SessionFile } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { elsewhere } from "./__fixtures__/caller-ends.js";
import { makeApiKey, slideSettled, storeOf } from "./__fixtures__/engine-seams.js";
import { readRow, runSql, useOAuthEngine } from "./__fixtures__/oauth-engine.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";
import type { VaultEngine } from "./vault-engine.js";

/**
 * `assertFlowPending`: whether the secret still holds a flow's start. It refuses what the
 * completion refuses, with the completion's row, passes without one, and holds no session open.
 */

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const ctx = useOAuthEngine();
const opened: VaultEngine[] = [];

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  for (const engine of opened.splice(0)) await engine.destroy();
});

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

interface Flow {
  secretId: string;
  flowMark: string;
}

const check = ({ secretId, flowMark }: Flow): unknown =>
  ctx.engine.assertFlowPending(secretId, flowMark);

const complete = (engine: VaultEngine, { secretId, flowMark }: Flow): Promise<void> =>
  engine.completeOAuthFlow(secretId, "S3CRET-TOKEN-late", undefined, undefined, flowMark);

/** What the call throws before it returns: a rejected promise is none. */
function thrownBy(call: () => unknown): unknown {
  try {
    call();
  } catch (err) {
    return err;
  }
  return undefined;
}

/** Every row of the trail, a read's too, counted in the file: a sealed engine answers no query. */
function trailLength(): number {
  return (readRow(ctx.dbPath, "SELECT COUNT(*) AS count FROM audit_log") as { count: number })
    .count;
}

function callbackRows(secretId: string): unknown[] {
  return ctx.engine
    .queryAudit({ secretId, eventType: AuditEventType.OAUTH_CALLBACK })
    .map(({ success, principal_id, detail }) => ({ success, principal_id, detail }));
}

function sessionFile(): SessionFile {
  return JSON.parse(readFileSync(join(dirname(ctx.dbPath), "session.json"), "utf8")) as SessionFile;
}

describe("assertFlowPending — the secret still holds the flow's start", () => {
  it("passes in its own turn, answers nothing and writes no row, however often it is asked", async () => {
    const flow = await ctx.engine.createOAuthSecret("gh", config());
    const before = trailLength();

    expect([check(flow), check(flow), check(flow)]).toEqual([undefined, undefined, undefined]);

    expect(trailLength()).toBe(before);
  });

  it("the last start of a restarted flow passes", async () => {
    await ctx.engine.createOAuthSecret("gh", config());
    const restarted = await ctx.engine.createOAuthSecret("gh", config());

    expect(check(restarted)).toBeUndefined();
  });
});

interface Refusal {
  what: string;
  end: () => Promise<Flow>;
  code: ErrorCode;
  message: string;
  status?: string;
}

const REFUSALS: Refusal[] = [
  {
    what: "a revoke",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      await ctx.engine.revokeSecret("secret://gh");
      return flow;
    },
    code: ErrorCode.SECRET_REVOKED,
    message: "Secret revoked",
    status: "revoked",
  },
  {
    what: "a revoke by a second engine on the same file",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      await (await elsewhere(ctx.engine, opened)).revokeSecret("secret://gh");
      return flow;
    },
    code: ErrorCode.SECRET_REVOKED,
    message: "Secret revoked",
    status: "revoked",
  },
  {
    what: "a restart",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      await ctx.engine.createOAuthSecret("gh", config());
      return flow;
    },
    code: ErrorCode.OAUTH_FLOW_FAILED,
    message: "OAuth flow failed: OAuth flow superseded",
    status: "pending",
  },
  {
    what: "a restart by a second engine on the same file",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      await (await elsewhere(ctx.engine, opened)).createOAuthSecret("gh", config());
      return flow;
    },
    code: ErrorCode.OAUTH_FLOW_FAILED,
    message: "OAuth flow failed: OAuth flow superseded",
    status: "pending",
  },
  {
    what: "a completion",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      await complete(ctx.engine, flow);
      return flow;
    },
    code: ErrorCode.OAUTH_FLOW_FAILED,
    message: "OAuth flow failed: the secret is no longer pending",
    status: "active",
  },
  {
    what: "a mark left out by a caller without the types",
    end: async () => {
      const { secretId } = await ctx.engine.createOAuthSecret("gh", config());
      return { secretId } as Flow;
    },
    code: ErrorCode.OAUTH_FLOW_FAILED,
    message: "OAuth flow failed: OAuth flow superseded",
    status: "pending",
  },
  {
    what: "the OAuth row gone",
    end: async () => {
      const flow = await ctx.engine.createOAuthSecret("gh", config());
      runSql(ctx.dbPath, "DELETE FROM oauth_tokens WHERE secret_id = ?", flow.secretId);
      return flow;
    },
    code: ErrorCode.OAUTH_NOT_CONFIGURED,
    message: VaultError.oauthNotConfigured().message,
    status: "pending",
  },
  {
    what: "a secret of another type",
    end: async () => {
      const { flowMark } = await ctx.engine.createOAuthSecret("gh", config());
      return { secretId: await makeApiKey(ctx.engine, "key"), flowMark };
    },
    code: ErrorCode.OAUTH_NOT_CONFIGURED,
    message: VaultError.oauthNotConfigured().message,
    status: "active",
  },
  {
    what: "no such secret",
    end: async () => ({ secretId: "no-such-id", flowMark: "no-such-mark" }),
    code: ErrorCode.SECRET_NOT_FOUND,
    message: VaultError.secretNotFound().message,
  },
];

describe("assertFlowPending — what ended the flow's start is refused", () => {
  it.each(REFUSALS)(
    "$what: refused in its own turn, with the one failed row a completion leaves for it",
    async ({ end, code, message, status }) => {
      const flow = await end();
      const row = {
        success: false,
        principal_id: null,
        detail: { ...(status === undefined ? {} : { status }), error: code },
      };
      const before = callbackRows(flow.secretId);
      const trail = trailLength();

      const err = thrownBy(() => check(flow));

      expect(err).toBeInstanceOf(VaultError);
      expect([(err as VaultError).code, (err as VaultError).message]).toEqual([code, message]);
      expect(trailLength() - trail).toBe(1);
      expect(callbackRows(flow.secretId)).toEqual([row, ...before]);
      await expectVaultError(() => complete(ctx.engine, flow), code);
      expect(callbackRows(flow.secretId)).toEqual([row, row, ...before]);
    },
  );

  it("a refusal whose row cannot be written answers the audit's words, and asked again the refusal with its one row", async () => {
    const flow = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.revokeSecret("secret://gh");
    vi.spyOn(storeOf(ctx.engine), "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(() => check(flow));
    expect(callbackRows(flow.secretId)).toEqual([]);

    await expectVaultError(() => check(flow), ErrorCode.SECRET_REVOKED);
    expect(callbackRows(flow.secretId)).toHaveLength(1);
  });
});

describe("assertFlowPending — the session", () => {
  it("a sealed vault is VAULT_LOCKED, with no row", async () => {
    const flow = await ctx.engine.createOAuthSecret("gh", config());
    await ctx.engine.lock();
    const before = trailLength();

    const err = thrownBy(() => check(flow));

    expect(err).toMatchObject({ code: ErrorCode.VAULT_LOCKED });
    expect(trailLength()).toBe(before);
  });

  it("neither a pass nor a refusal slides a file session, and behind its expiry the check seals the engine", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const waiting = await ctx.engine.createOAuthSecret("gh", config());
    const ended = await ctx.engine.createOAuthSecret("gl", config());
    await ctx.engine.revokeSecret("secret://gl");
    await slideSettled(ctx.engine);
    const expiry = sessionFile().expires_at;

    vi.setSystemTime(Date.now() + 2 * SESSION_SLIDE_INTERVAL_MS);
    check(waiting);
    await expectVaultError(() => check(ended), ErrorCode.SECRET_REVOKED);
    await slideSettled(ctx.engine);
    expect(sessionFile().expires_at).toBe(expiry);

    const trail = trailLength();
    vi.setSystemTime(Date.now() + DEFAULT_SESSION_TTL_MS);
    expect(thrownBy(() => check(waiting))).toMatchObject({ code: ErrorCode.VAULT_LOCKED });
    expect(ctx.engine.getState()).toBe(VaultState.SEALED);
    expect(trailLength()).toBe(trail);
  });
});
