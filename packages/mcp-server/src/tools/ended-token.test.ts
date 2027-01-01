import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { text as textOf } from "node:stream/consumers";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import {
  connectInMemoryClient,
  connectModernInMemoryClient,
  expectAbsent,
  listenOnLoopback,
  registerAgents,
  stubbedDerivations,
  trailUnder,
} from "@harpoc/test-utils";
import type { InMemoryMcpClient, LoopbackListener } from "@harpoc/test-utils";
import { VaultEngine } from "@harpoc/core";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { startMcpHttpServer } from "../http.js";
import { createStdioServerFactory } from "../server.js";

vi.mock("../../../core/dist/crypto/argon2.js", async (importOriginal) =>
  (await import("@harpoc/test-utils")).argon2DistStub(importOriginal),
);

/** A row builds a real engine and runs a form over loopback, which a loaded runner takes past the package's 5 s. */
const ROW_TIMEOUT_MS = 30_000;
const SETTLED = { timeout: 10_000 };

const AGENT = "builder";
const HELD = "held-key";
const HANDLE = `secret://${HELD}`;
const FORM_VALUE = "typed-into-the-form-4c1e";
const TOKEN_TTL_MS = 60_000;
const CLIENT = { name: "form-client", version: "1.0.0" };
const WITH_FORMS = { capabilities: { elicitation: { url: {} } } };

type Row = ReturnType<typeof trailUnder>[number];
const NAME_READ: Row = [AuditEventType.VAULT_READ, true, undefined];

let provider: LoopbackListener;
/** Each request the OAuth provider got: whether its client secret was the form's text. */
let asked: boolean[];
let dir: string;
let engine: VaultEngine;
let token: string;
let jti: string;

beforeAll(async () => {
  provider = await listenOnLoopback(
    createServer((req, res) => {
      void textOf(req).then((body) => {
        asked.push(new URLSearchParams(body).get("client_secret") === FORM_VALUE);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "S3CRET-TOKEN-ended-form", expires_in: 3600 }));
      });
    }),
  );
});

afterAll(async () => {
  await provider.close();
});

beforeEach(async () => {
  asked = [];
  dir = mkdtempSync(join(tmpdir(), "harpoc-mcp-ended-token-"));
  engine = new VaultEngine({
    dbPath: join(dir, "test.vault.db"),
    sessionPath: join(dir, "session.json"),
    sessionMode: "memory",
  });
  await engine.initVault("password");
  registerAgents(engine, AGENT);
  await engine.createSecret({
    name: HELD,
    type: "api_key",
    value: new Uint8Array(Buffer.from("v1", "utf8")),
  });
  engine.grantPolicy(
    {
      secretId: await engine.resolveSecretId(HANDLE),
      principalType: "agent",
      principalId: AGENT,
      permissions: ["rotate"],
    },
    "test-admin",
  );
  token = engine.createToken(AGENT, ["create", "rotate"], TOKEN_TTL_MS);
  jti = engine.verifyToken(token).jti;
}, ROW_TIMEOUT_MS);

afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** Every secret of the vault: its name, its status, its version. */
const stored = (): unknown[] =>
  engine
    .listSecrets()
    .map(({ name, status, version }) => [name, status, version])
    .sort();

const isStored = async (handle: string): Promise<boolean> =>
  Buffer.from(await engine.getSecretValue(handle)).equals(Buffer.from(FORM_VALUE, "utf8"));

const holdsTheText: Record<string, () => Promise<boolean>> = {
  create_secret: () => isStored("secret://new-key"),
  rotate_secret: () => isStored(HANDLE),
  // That secret's value is the provider's token: a refresh sends the stored client secret again.
  start_oauth_flow: async () => {
    asked = [];
    await engine.refreshOAuthToken(await engine.resolveSecretId("secret://gh-app"));
    return asked[0] === true;
  },
};

/** The one-time form's address, once the client was asked to open it: it accepts at once and posts nothing. */
function openedForm(client: Client): Promise<string> {
  return new Promise((resolve) => {
    client.setRequestHandler("elicitation/create", (request) => {
      resolve((request.params as { url: string }).url);
      return Promise.resolve({ action: "accept" as const });
    });
  });
}

async function submit(form: string): Promise<void> {
  const answer = await fetch(form, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ value: FORM_VALUE }).toString(),
  });
  expect(answer.status).toBe(200);
}

it("the engine derives on the stand-in", () => {
  expect(stubbedDerivations()).toBeGreaterThan(0);
});

describe(
  "a launch token revoked while a tool's value form is open",
  { timeout: ROW_TIMEOUT_MS },
  () => {
    const CREATE = { name: "new-key", type: "api_key" };
    const ROTATE = { handle: HANDLE };
    const grant = (): Record<string, unknown> => ({
      name: "gh-app",
      provider: "custom",
      grant_type: "client_credentials",
      client_id: "client-1",
      token_endpoint: `http://127.0.0.1:${String(provider.port)}/token`,
    });

    /** The protocol revision, the tool, its arguments, its method's row, the rows ahead of its form, and what its success leaves. */
    const calls: [
      revision: "2025-11-25" | "2026-07-28",
      tool: string,
      args: () => Record<string, unknown>,
      eventType: AuditEventType,
      ahead: Row[],
      made: unknown[],
    ][] = [
      [
        "2025-11-25",
        "create_secret",
        () => CREATE,
        AuditEventType.SECRET_CREATE,
        [NAME_READ],
        [
          [HELD, "active", 1],
          ["new-key", "active", 1],
        ],
      ],
      [
        "2026-07-28",
        "create_secret",
        () => CREATE,
        AuditEventType.SECRET_CREATE,
        [NAME_READ],
        [
          [HELD, "active", 1],
          ["new-key", "active", 1],
        ],
      ],
      [
        "2025-11-25",
        "rotate_secret",
        () => ROTATE,
        AuditEventType.SECRET_ROTATE,
        [],
        [[HELD, "active", 2]],
      ],
      [
        "2026-07-28",
        "rotate_secret",
        () => ROTATE,
        AuditEventType.SECRET_ROTATE,
        [],
        [[HELD, "active", 2]],
      ],
      [
        "2025-11-25",
        "start_oauth_flow",
        grant,
        AuditEventType.OAUTH_AUTHORIZE,
        [],
        [
          ["gh-app", "active", 1],
          [HELD, "active", 1],
        ],
      ],
    ];

    let mcp: InMemoryMcpClient;

    afterEach(async () => {
      await mcp.close();
    });

    /** The tool's answer to a form that is submitted once `meanwhile` has run behind the guard's last look at the token. */
    async function answered(
      revision: "2025-11-25" | "2026-07-28",
      tool: string,
      args: Record<string, unknown>,
      meanwhile: () => void,
    ): Promise<{ isError?: boolean; text: string }> {
      const guard = vi.spyOn(engine, "isTokenRevoked");
      const factory = createStdioServerFactory({ engine, launchToken: token });
      mcp =
        revision === "2025-11-25"
          ? await connectInMemoryClient(factory(), CLIENT, WITH_FORMS)
          : await connectModernInMemoryClient(factory, CLIENT, WITH_FORMS);
      const opened = openedForm(mcp.client);
      const called = mcp.callTool(tool, args);
      called.catch(() => undefined);
      const form = await Promise.race([
        opened,
        called.then(({ content }): never => {
          throw new Error(`answered ahead of its form: ${content[0]?.text ?? ""}`);
        }),
      ]);
      // The later revision opens the form in one call and waits for it in a second, each guarded.
      await vi.waitFor(
        () => expect(guard).toHaveBeenCalledTimes(revision === "2025-11-25" ? 1 : 2),
        SETTLED,
      );
      meanwhile();
      await submit(form);
      const { isError, content } = await called;
      return { isError, text: content[0]?.text ?? "" };
    }

    it.each(calls)(
      "%s: %s answers TOKEN_REVOKED, stores nothing, asks no provider and leaves its method's one failed row",
      async (revision, tool, args, eventType, ahead) => {
        const before = stored();

        const { isError, text } = await answered(revision, tool, args(), () =>
          engine.revokeToken(jti),
        );

        expectAbsent(text, FORM_VALUE);
        expect(text).toBe("[TOKEN_REVOKED] Token revoked");
        expect(isError).toBe(true);
        expect(stored()).toStrictEqual(before);
        expect(asked).toStrictEqual([]);
        expect(trailUnder(engine, AGENT)).toStrictEqual([
          [eventType, false, ErrorCode.TOKEN_REVOKED],
          ...ahead,
        ]);
      },
    );

    it.each(calls)(
      "control, %s: %s under a token that holds stores what the form sent",
      async (revision, tool, args, eventType, ahead, made) => {
        const { isError, text } = await answered(revision, tool, args(), () => undefined);

        expectAbsent(text, FORM_VALUE);
        expect(isError).toBeUndefined();
        expect(stored()).toStrictEqual(made);
        expect(asked).toStrictEqual(tool === "start_oauth_flow" ? [true] : []);
        expect(trailUnder(engine, AGENT)).toStrictEqual([[eventType, true, undefined], ...ahead]);
        expect(await holdsTheText[tool]?.()).toBe(true);
      },
    );
  },
);

describe(
  "an HTTP session closed by the sweep under an open form",
  { timeout: ROW_TIMEOUT_MS },
  () => {
    it.each<[string, ErrorCode, () => void]>([
      ["revoked", ErrorCode.TOKEN_REVOKED, () => engine.revokeToken(jti)],
      [
        "expired",
        ErrorCode.TOKEN_EXPIRED,
        () => {
          vi.useFakeTimers({ toFake: ["Date"] });
          vi.setSystemTime(Date.now() + TOKEN_TTL_MS + 1_000);
        },
      ],
    ])(
      "its token %s: create_secret, which goes on without a value there, is refused %s, leaves its one failed secret.create row and no pending secret",
      async (_how, code, end) => {
        const live = await startMcpHttpServer({
          engine,
          port: 0,
          sessionLimits: { sweepIntervalMs: 600_000 },
        });
        const client = new Client(CLIENT, WITH_FORMS);
        try {
          await client.connect(
            new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${live.port}/mcp`), {
              requestInit: { headers: { Authorization: `Bearer ${token}` } },
            }),
          );
          const create = vi.spyOn(engine, "createSecret");
          const opened = new Promise<void>((resolve) => {
            client.setRequestHandler("elicitation/create", () => {
              resolve();
              return new Promise<never>(() => undefined);
            });
          });
          client
            .callTool({ name: "create_secret", arguments: { name: "new-key", type: "api_key" } })
            .catch(() => undefined);
          await opened;

          end();
          live.sweepSessions();
          await vi.waitFor(() => expect(create).toHaveBeenCalledTimes(1), SETTLED);
          await create.mock.results[0]?.value.catch(() => undefined);

          expect("value" in (create.mock.calls[0]?.[0] as object)).toBe(false);
          expect(stored()).toStrictEqual([[HELD, "active", 1]]);
          expect(trailUnder(engine, AGENT)).toStrictEqual([
            [AuditEventType.SECRET_CREATE, false, code],
            NAME_READ,
          ]);
        } finally {
          await client.close().catch(() => undefined);
          await live.close();
        }
      },
    );
  },
);
