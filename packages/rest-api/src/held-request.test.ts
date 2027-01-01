import { mkdtempSync, rmSync } from "node:fs";
import { createServer, request } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { json } from "node:stream/consumers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { VaultEngine } from "@harpoc/core";
import { AuditEventType, ErrorCode, injectionPolicyInputSchema } from "@harpoc/shared";
import {
  listenOnLoopback,
  registerAgents,
  silenceAuditLines,
  stubbedDerivations,
  trailUnder,
} from "@harpoc/test-utils";
import type { LoopbackListener } from "@harpoc/test-utils";
import { startServer } from "./server.js";

vi.mock("../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

const CREDENTIAL = "sk-held-request-5f0c3e9b7a21";
const NAME = "held-key";
const HANDLE = `secret://${NAME}`;
const USE_PATH = `/api/v1/secrets/${NAME}/use`;
const TOKEN_TTL_MS = 60_000;
const CLIENT_TIMEOUT_MS = 10_000;

/** A response as its status and its error code; a success has none. */
type Answer = [status: number, code: string | undefined];

interface Sent {
  method: string;
  path: string;
  body: unknown;
}

/** A request whose head is on the wire and whose body waits for `send`. */
interface OpenRequest {
  answered: Promise<Answer>;
  send(): void;
}

silenceAuditLines();

describe("a request whose body is held while its token ends", () => {
  let dir: string;
  let vault: VaultEngine;
  let rest: Server;
  let upstream: LoopbackListener;
  let upstreamUrl: string;
  /** Each request the upstream got: its path, and whether the credential was in it. */
  let injected: { path: string | undefined; credential: boolean }[];

  beforeEach(async () => {
    injected = [];
    upstream = await listenOnLoopback(
      createServer((req, res) => {
        injected.push({
          path: req.url,
          credential: req.headers.authorization === `Bearer ${CREDENTIAL}`,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      }),
    );
    upstreamUrl = `http://127.0.0.1:${String(upstream.port)}`;

    dir = mkdtempSync(join(tmpdir(), "harpoc-held-request-"));
    vault = new VaultEngine({
      dbPath: join(dir, "test.vault.db"),
      sessionPath: join(dir, "session.json"),
      sessionMode: "memory",
    });
    await vault.initVault("password");
    await vault.createSecret({
      name: NAME,
      type: "api_key",
      value: new Uint8Array(Buffer.from(CREDENTIAL, "utf8")),
    });
    await vault.setInjectionPolicy(HANDLE, { url_allowlist: [`${upstreamUrl}/*`] });
    registerAgents(vault, "holder", "bystander");
    vault.grantPolicy(
      {
        secretId: await vault.resolveSecretId(HANDLE),
        principalType: "agent",
        principalId: "holder",
        permissions: ["use"],
      },
      "test-admin",
    );

    vi.spyOn(console, "log").mockImplementation(() => {});
    rest = (await startServer({ engine: vault, port: 0 })) as Server;
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    try {
      await new Promise<void>((resolve) => {
        rest.close(() => resolve());
        rest.closeAllConnections();
      });
      await upstream.close();
      await vault.destroy();
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  function open(token: string, { method, path, body }: Sent): OpenRequest {
    const bytes = Buffer.from(JSON.stringify(body), "utf8");
    const req = request({
      host: "127.0.0.1",
      port: (rest.address() as AddressInfo).port,
      method,
      path,
      agent: false,
      signal: AbortSignal.timeout(CLIENT_TIMEOUT_MS),
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
        "content-length": bytes.byteLength,
      },
    });
    const answered = new Promise<Answer>((resolve, reject) => {
      req.once("error", reject);
      req.once("response", (res) => {
        json(res).then(
          (parsed) => resolve([res.statusCode as number, (parsed as { error?: string }).error]),
          reject,
        );
      });
    });
    answered.catch(() => undefined);
    req.flushHeaders();
    return { answered, send: () => req.end(bytes) };
  }

  /** `sent` under `token`, `end` run whole between the listener's check of the token and the body's first byte. */
  async function heldAcross(end: () => void, token: string, sent: Sent): Promise<Answer> {
    const verify = vault.verifyToken.bind(vault);
    const checked = new Promise<void>((resolve) => {
      vi.spyOn(vault, "verifyToken").mockImplementationOnce((raw) => {
        const payload = verify(raw);
        resolve();
        return payload;
      });
    });
    const held = open(token, sent);
    await Promise.race([
      checked,
      held.answered.then(([status]) => {
        throw new Error(`answered ${String(status)} ahead of its body`);
      }),
    ]);
    await new Promise((resolve) => setImmediate(resolve));
    end();
    held.send();
    return held.answered;
  }

  /** What a request that starts after the end is answered. */
  function fresh(token: string, sent: Sent): Promise<Answer> {
    const request = open(token, sent);
    request.send();
    return request.answered;
  }

  const use = (): Sent => ({
    method: "POST",
    path: USE_PATH,
    body: {
      action: {
        type: "http",
        method: "GET",
        url: `${upstreamUrl}/held`,
        injection: { type: "bearer" },
      },
    },
  });

  it("the engine derives on the stand-in", () => {
    expect(stubbedDerivations()).toBeGreaterThan(0);
  });

  it("control: a use whose token stays valid is served, the credential injected once", async () => {
    const token = vault.createToken("holder", ["use"]);

    expect(await heldAcross(() => undefined, token, use())).toStrictEqual([200, undefined]);

    expect(injected).toStrictEqual([{ path: "/held", credential: true }]);
    expect(trailUnder(vault, "holder")).toStrictEqual([
      [AuditEventType.SECRET_USE, true, undefined],
    ]);
  });

  it.each<[string, ErrorCode, (jti: string) => void]>([
    ["is revoked", ErrorCode.TOKEN_REVOKED, (jti) => vault.revokeToken(jti)],
    [
      "ends with its agent's deactivation",
      ErrorCode.TOKEN_REVOKED,
      () => vault.deactivateAgent("holder"),
    ],
    ["ends with its agent's deletion", ErrorCode.TOKEN_REVOKED, () => vault.deleteAgent("holder")],
    [
      "expires",
      ErrorCode.TOKEN_EXPIRED,
      () => {
        vi.useFakeTimers({ toFake: ["Date"] });
        vi.setSystemTime(Date.now() + TOKEN_TTL_MS + 1_000);
      },
    ],
  ])(
    "a use whose token %s is 401 %s as the next request with it is, sends nothing and leaves its one failed secret.use row",
    async (_how, code, end) => {
      const token = vault.createToken("holder", ["use"], TOKEN_TTL_MS);
      const { jti } = vault.verifyToken(token);

      const answer = await heldAcross(() => end(jti), token, use());

      expect(answer).toStrictEqual([401, code]);
      expect(await fresh(token, use())).toStrictEqual(answer);
      expect(injected).toStrictEqual([]);
      expect(trailUnder(vault, "holder")).toStrictEqual([[AuditEventType.SECRET_USE, false, code]]);
    },
  );

  it.each<[string, string, () => unknown]>([
    [
      "an injection policy (PUT /secrets/:handle/injection-policy)",
      `/api/v1/secrets/${NAME}/injection-policy`,
      () =>
        injectionPolicyInputSchema.parse({
          url_allowlist: [`${upstreamUrl}/*`, "http://127.0.0.1:9/*"],
        }),
    ],
    [
      "a grant (PUT /agents/:name/secrets/:handle/permissions)",
      `/api/v1/agents/bystander/secrets/${NAME}/permissions`,
      () => ({ permissions: ["use"] }),
    ],
  ])(
    "an administrator's write of %s whose token is revoked is 401 TOKEN_REVOKED as the next request with it is, writes nothing and leaves its one failed policy.grant row",
    async (_what, path, body) => {
      const token = vault.createToken("operator", ["admin"], undefined, { principalType: "user" });
      const { jti } = vault.verifyToken(token);
      const sent: Sent = { method: "PUT", path, body: body() };

      const answer = await heldAcross(() => vault.revokeToken(jti), token, sent);

      expect(answer).toStrictEqual([401, ErrorCode.TOKEN_REVOKED]);
      expect(await fresh(token, sent)).toStrictEqual(answer);
      expect((await vault.getInjectionPolicy(HANDLE)).url_allowlist).toStrictEqual([
        `${upstreamUrl}/*`,
      ]);
      expect(vault.listAgentPolicies("bystander")).toStrictEqual([]);
      expect(trailUnder(vault, "operator")).toStrictEqual([
        [AuditEventType.POLICY_GRANT, false, ErrorCode.TOKEN_REVOKED],
      ]);
    },
  );

  it("one whose body its schema refuses is 400 under an ended token too: no engine call judges it, and it leaves no row", async () => {
    const token = vault.createToken("holder", ["use"]);
    const { jti } = vault.verifyToken(token);

    const answer = await heldAcross(() => vault.revokeToken(jti), token, {
      ...use(),
      body: { action: { type: "no-such-context" } },
    });

    expect(answer).toStrictEqual([400, ErrorCode.SCHEMA_VALIDATION_ERROR]);
    expect(trailUnder(vault, "holder")).toStrictEqual([]);
  });

  it("one whose body names a secret outside its token's scope is 403 under an ended token too, with its access.denied row, and creates nothing", async () => {
    const token = vault.createToken("holder", ["create"], undefined, { secrets: ["gh-*"] });
    const { jti } = vault.verifyToken(token);

    const answer = await heldAcross(() => vault.revokeToken(jti), token, {
      method: "POST",
      path: "/api/v1/secrets",
      body: { name: "other-key", type: "api_key" },
    });

    expect(answer).toStrictEqual([403, ErrorCode.ACCESS_DENIED]);
    expect(vault.listSecrets().map((secret) => secret.name)).toStrictEqual([NAME]);
    expect(trailUnder(vault, "holder")).toStrictEqual([
      [AuditEventType.ACCESS_DENIED, false, ErrorCode.ACCESS_DENIED],
    ]);
  });
});
