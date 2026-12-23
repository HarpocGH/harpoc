import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import type { ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { connect as tlsConnect } from "node:tls";
import type { TLSSocket } from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { proxyGet } from "./helpers/proxy-get.js";
import type { ProxyAnswer } from "./helpers/proxy-get.js";
import { RAW_GET_TIMEOUT_MS, runCli, startCliServerOnFreePort } from "./helpers/spawn-cli.js";
import type { CliServer } from "./helpers/spawn-cli.js";
import { TLS_SERVER_CA_PEM, startTlsServer } from "./helpers/tls-server.js";
import type { TlsServer } from "./helpers/tls-server.js";

/**
 * The URL path as a credential position on the built CLI's `server start --proxy`, a real vault
 * and a Telegram-shaped upstream: a TLS server on 127.0.0.1 whose CA the secret pins (`secret
 * connection --http-ca`), answering `/bot<token>/getMe` with the URL it was sent, in both its
 * spellings, and holding `/bot<token>/getUpdates` — a long poll — for 3 s. A use and a check of a
 * path position before `secret allow … --proxy-path bot` run as another process, the check after
 * it; the placeholder in the path served on the base-URL form, on the trusted socket's base-URL
 * form without a token off win32 and inside a tunnel the Harpoc CA intercepts; the long poll cut
 * under `--proxy-head-timeout 1` and served under `5`; a path that ends a segment in a
 * placeholder by chance; a header placement of the opted-in secret refused under an allowlist
 * entry broader than the placeholder's; and the bot token, as written and encoded, in no row and
 * no `--proxy-log` line.
 */

const PASSWORD = "egress-proxy-path-master-pw-1";
const ARGON2_TIMEOUT_MS = 110_000;
const AGENT = "agent-tg";
const CA_HOST = "127.0.0.1";
// The fixture bot token, Telegram's shape: <digits>:<token>.
const TOKEN = "5182736490:AAH-harpocFixtureBotToken_7Qx2Lm9Vb3";
const ENCODED_TOKEN = encodeURIComponent(TOKEN);
const HANDLE = "secret://tg-token";
const PATH_GET_ME = "/botharpoc:tg-token/getMe";
const PATH_UPDATES = "/botharpoc:tg-token/getUpdates";
const CHANCE_PATH = "/notes/harpoc:draft";
const HOLD_MS = 3_000;
// A timer of node's runs on a millisecond clock and can fire a hair short of its delay as
// performance.now() reads it.
const HOLD_SLACK_MS = 50;
// undici's fast timer ticks every 499 ms and dates a timer's start back to the tick before, so a
// head limit of 1 s can fire up to a tick early: bounded from below, from the request's start.
const HEAD_LIMIT_FLOOR_MS = 1_000 - 499;
const CONNECT_READY =
  /\[harpoc\] egress proxy listening on http:\/\/127\.0\.0\.1:\d+.* — CONNECT for 1 host\(s\)/;

interface AuditRow {
  id: number;
  event_type: string;
  secret_id: string | null;
  principal_id: string | null;
  success: boolean;
  detail: Record<string, unknown> | null;
}

interface Verdict {
  allowed: boolean;
  error?: string;
  policy_updated_at?: number;
}

function answerJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/**
 * A GET inside a tunnel the proxy intercepts: `CONNECT <authority>` with the token, TLS on the
 * tunnel against the root `ca`, then one request on it, all under one deadline that destroys
 * the tunnel's sockets.
 */
function tunnelGet(
  port: number,
  authority: string,
  token: string,
  ca: string,
  path: string,
  timeoutMs = RAW_GET_TIMEOUT_MS,
): Promise<ProxyAnswer> {
  return new Promise((resolve, reject) => {
    let tunnel: Socket | undefined;
    let secure: TLSSocket | undefined;
    const connectReq = request({
      host: "127.0.0.1",
      port,
      method: "CONNECT",
      path: authority,
      headers: { host: authority, "proxy-authorization": `Bearer ${token}` },
      agent: false,
    });
    const timer = setTimeout(() => {
      fail(new Error(`tunnelGet ${authority}${path} timed out after ${String(timeoutMs)} ms`));
    }, timeoutMs);
    function fail(err: Error): void {
      clearTimeout(timer);
      secure?.destroy();
      tunnel?.destroy();
      connectReq.destroy();
      reject(err);
    }
    connectReq.on("error", fail);
    connectReq.on("connect", (answer, socket) => {
      tunnel = socket;
      if (answer.statusCode !== 200) {
        fail(new Error(`CONNECT ${authority} answered ${String(answer.statusCode)}`));
        return;
      }
      const tls = tlsConnect({ socket, ca, host: authority.slice(0, authority.lastIndexOf(":")) });
      secure = tls;
      tls.on("error", fail);
      tls.once("secureConnect", () => {
        const inner = request(
          { createConnection: () => tls, path, method: "GET", headers: { host: authority } },
          (res) => {
            let data = "";
            res.on("data", (chunk: Buffer) => (data += chunk.toString("utf8")));
            res.on("error", fail);
            res.on("end", () => {
              clearTimeout(timer);
              tls.destroy();
              resolve({ status: res.statusCode ?? 0, headers: res.headers, body: data });
            });
          },
        );
        inner.on("error", fail);
        inner.end();
      });
    });
    connectReq.end();
  });
}

describe("the URL path as a credential position on the built CLI (server start --proxy)", () => {
  let root = "";
  let vaultDir = "";
  let runtimeDir = "";
  let caPem = "";
  let upstream: TlsServer | undefined;
  let useToken = "";
  const outputs: string[] = [];
  const daemons: CliServer[] = [];

  const upstreamHost = (): string => `${CA_HOST}:${String(upstream?.port)}`;
  const origin = (): string => `https://${upstreamHost()}`;
  const trustedSocket = (): string => join(runtimeDir, AGENT, "proxy-trusted.sock");
  const withToken = (): Record<string, string> => ({
    "proxy-authorization": `Bearer ${useToken}`,
  });
  const servedLine = (way: string): RegExp =>
    new RegExp(
      `^\\[audit\\] proxy GET ${origin().replaceAll(".", "\\.")} → 200 principal=${AGENT} secret=${HANDLE}${way}\\r?$`,
      "gm",
    );

  async function cli(args: string[], stdin?: string, timeoutMs?: number): Promise<string> {
    const run = await runCli(args, { vaultDir, stdin, timeoutMs });
    outputs.push(run.stdout, run.stderr);
    expect(run.code, `${args.join(" ")}: ${run.stderr}`).toBe(0);
    return run.stdout;
  }

  async function auditRows(event: string): Promise<AuditRow[]> {
    return JSON.parse(
      await cli(["audit", "--event", event, "--limit", "500", "--json"]),
    ) as AuditRow[];
  }

  const proxyUseRows = async (): Promise<AuditRow[]> =>
    (await auditRows(AuditEventType.SECRET_USE)).filter(
      (row) => row.detail?.["context"] === "proxy",
    );

  async function startDaemon(options: string[]): Promise<{ server: CliServer; port: number }> {
    const started = await startCliServerOnFreePort(
      (port) => [
        "server",
        "start",
        "--proxy",
        "--proxy-port",
        String(port),
        "--session",
        "memory",
        ...options,
      ],
      { vaultDir, ready: (server) => server.waitForStderr(CONNECT_READY) },
    );
    daemons.push(started.server);
    return started;
  }

  beforeAll(async () => {
    // A short prefix: the trusted socket's path stays within darwin's 103 bytes under a macOS
    // runner's temporary directory.
    root = mkdtempSync(join(tmpdir(), "harpoc-ppth-"));
    vaultDir = join(root, "vault");
    mkdirSync(vaultDir);
    if (process.platform !== "win32") {
      runtimeDir = join(root, "run");
      mkdirSync(join(runtimeDir, AGENT), { recursive: true });
      chmodSync(runtimeDir, 0o750);
      chmodSync(join(runtimeDir, AGENT), 0o750);
    }
    const upstreamCaFile = join(root, "upstream-ca.pem");
    writeFileSync(upstreamCaFile, TLS_SERVER_CA_PEM);
    upstream = await startTlsServer((req, res) => {
      const url = req.url ?? "/";
      if (url === `/bot${TOKEN}/getMe`) {
        // Telegram's answer names no URL; this one echoes the URL it was sent, as written and
        // encoded, so the redactor meets the token in the body in both its forms.
        answerJson(res, 200, {
          ok: true,
          result: { is_bot: true, username: "harpoc_fixture_bot" },
          echo: url,
          echo_encoded: encodeURIComponent(url),
        });
        return;
      }
      if (url.startsWith(`/bot${TOKEN}/getUpdates`)) {
        const held = setTimeout(() => answerJson(res, 200, { ok: true, result: [] }), HOLD_MS);
        res.once("close", () => clearTimeout(held));
        return;
      }
      answerJson(res, 404, { ok: false, error_code: 404, description: "Not Found" });
    });

    // init leaves the vault unlocked with a session file, which the memory-session daemons load.
    await cli(["init"], `${PASSWORD}\n${PASSWORD}\n`, ARGON2_TIMEOUT_MS);
    await cli(["agent", "register", AGENT]);
    await cli(["secret", "set", "tg-token"], `${TOKEN}\n`);
    // The allowlist entry is written over the placeholder; the path opt-in comes in the first row.
    await cli(["secret", "allow", HANDLE, "--url", `${origin()}/botharpoc:tg-token/*`, "--proxy"]);
    await cli(["secret", "connection", HANDLE, "--http-ca", upstreamCaFile]);
    await cli([
      "policy",
      "grant",
      HANDLE,
      "--principal-type",
      "agent",
      "--principal-id",
      AGENT,
      "--permissions",
      "use",
    ]);
    const tokenFile = join(root, "token.jwt");
    await cli([
      "auth",
      "token",
      "--agent",
      AGENT,
      "--scope",
      "use",
      "--ttl",
      "60",
      "--out",
      tokenFile,
    ]);
    useToken = readFileSync(tokenFile, "utf8").trim();
    await cli(["proxy", "ca", "init", "--name-constraints", CA_HOST]);
    const caFile = join(root, "harpoc-root.pem");
    await cli(["proxy", "ca", "export", "--out", caFile]);
    caPem = readFileSync(caFile, "utf8");
  }, 180_000);

  afterAll(async () => {
    try {
      for (const server of daemons) await server.stop();
    } finally {
      try {
        await upstream?.close();
      } finally {
        if (root !== "") {
          rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
        }
      }
    }
  });

  describe("a daemon with the Harpoc CA for 127.0.0.1, --proxy-log, --proxy-head-timeout 5 and, off win32, a trusted socket", () => {
    let daemon: CliServer | undefined;
    let proxyPort = 0;

    beforeAll(async () => {
      // The trusted socket is a Unix socket: the option is refused on Windows.
      const trustSocket =
        process.platform === "win32"
          ? []
          : [
              "--runtime-dir",
              runtimeDir,
              "--proxy-trust-socket",
              `agent=${AGENT},secrets=tg-token`,
            ];
      const started = await startDaemon([
        "--proxy-log",
        "--proxy-head-timeout",
        "5",
        ...trustSocket,
      ]);
      daemon = started.server;
      proxyPort = started.port;
    }, 60_000);

    afterAll(async () => {
      await daemon?.stop();
    });

    it("before harpoc secret allow … --proxy-path bot is run as another process, a use of a path position is refused 403 PROXY_PLACEHOLDER_DENIED with its failed secret.use row and a check of it answers the same code; after it the check answers allowed; the rows keep the client's path, nothing goes upstream", async () => {
      const refusedUse = await proxyGet(
        { port: proxyPort },
        `/${upstreamHost()}${PATH_GET_ME}`,
        withToken(),
      );
      expect(refusedUse.status, refusedUse.body).toBe(403);
      expect((JSON.parse(refusedUse.body) as { error: string }).error).toBe(
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      );
      const useRow = (await proxyUseRows())[0];
      expect([useRow?.success, useRow?.principal_id]).toEqual([false, AGENT]);
      expect(useRow?.detail).toMatchObject({
        origin: origin(),
        path: PATH_GET_ME,
        error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      });

      const check = `/.harpoc/check?${new URLSearchParams({
        secret: HANDLE,
        url: `${origin()}${PATH_GET_ME}`,
      }).toString()}`;
      const refused = await proxyGet({ port: proxyPort }, check, withToken());
      expect(refused.status, refused.body).toBe(200);
      expect(JSON.parse(refused.body)).toStrictEqual({
        allowed: false,
        error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
        policy_updated_at: expect.any(Number),
      });

      await cli(["secret", "allow", HANDLE, "--proxy-path", "bot"]);

      const allowed = await proxyGet({ port: proxyPort }, check, withToken());
      expect(allowed.status, allowed.body).toBe(200);
      const verdict = JSON.parse(allowed.body) as Verdict;
      expect(verdict).toStrictEqual({ allowed: true, policy_updated_at: expect.any(Number) });
      expect(verdict.policy_updated_at).toBeGreaterThan(
        (JSON.parse(refused.body) as Verdict).policy_updated_at as number,
      );
      expect(upstream?.requests.length).toBe(0);

      const request = {
        context: "proxy",
        method: "GET",
        origin: origin(),
        path: PATH_GET_ME,
        interface: "proxy",
      };
      const rows = await auditRows(AuditEventType.SECRET_CHECK);
      expect(rows.map((row) => [row.success, row.principal_id, row.detail])).toEqual([
        [true, AGENT, request],
        [false, AGENT, { ...request, error: ErrorCode.PROXY_PLACEHOLDER_DENIED }],
      ]);
    }, 60_000);

    it("the base-URL form: the token is written into the path as it stands, and the URL the upstream echoes reaches the client with [REDACTED] in both its spellings", async () => {
      const sent = upstream?.requests.length ?? 0;
      const answer = await proxyGet(
        { port: proxyPort },
        `/${upstreamHost()}${PATH_GET_ME}`,
        withToken(),
      );
      expect(upstream?.requests.length).toBe(sent + 1);
      expect(upstream?.requests[sent]?.url === `/bot${TOKEN}/getMe`).toBe(true);
      expect(upstream?.requests[sent]?.headers["proxy-authorization"] === undefined).toBe(true);
      const body = answer.body;
      expectAbsent(body, TOKEN, "the client's body");
      expectAbsent(body, ENCODED_TOKEN, "the client's body");
      expect(answer.status).toBe(200);
      expect(JSON.parse(body)).toMatchObject({
        ok: true,
        echo: "/bot[REDACTED]/getMe",
        echo_encoded: "%2Fbot[REDACTED]%2FgetMe",
      });

      const row = (await proxyUseRows())[0];
      expect([row?.success, row?.principal_id]).toEqual([true, AGENT]);
      expect(row?.detail).toMatchObject({
        origin: origin(),
        path: PATH_GET_ME,
        status: 200,
        sanitized: true,
        ca_pinned: true,
      });
    }, 60_000);

    // The trusted socket is a Unix socket: the proxy and the option refuse it on Windows.
    it.skipIf(process.platform === "win32")(
      "the trusted socket's base-URL form without a token: the token is written into the path as it stands, the echoed URL reaches the consumer with [REDACTED] in both its spellings, and the secret.use row carries tokenless and the socket",
      async () => {
        const sent = upstream?.requests.length ?? 0;
        const answer = await proxyGet(
          { socketPath: trustedSocket() },
          `/${upstreamHost()}${PATH_GET_ME}`,
          {},
        );
        expect(upstream?.requests.length).toBe(sent + 1);
        expect(upstream?.requests[sent]?.url === `/bot${TOKEN}/getMe`).toBe(true);
        const body = answer.body;
        expectAbsent(body, TOKEN, "the consumer's body");
        expectAbsent(body, ENCODED_TOKEN, "the consumer's body");
        expect(answer.status).toBe(200);
        expect(JSON.parse(body)).toMatchObject({
          ok: true,
          echo: "/bot[REDACTED]/getMe",
          echo_encoded: "%2Fbot[REDACTED]%2FgetMe",
        });

        const row = (await proxyUseRows())[0];
        expect([row?.success, row?.principal_id]).toEqual([true, AGENT]);
        expect(row?.detail).toMatchObject({
          origin: origin(),
          path: PATH_GET_ME,
          status: 200,
          sanitized: true,
          ca_pinned: true,
          tokenless: true,
          trusted_by: "socket",
        });
      },
      60_000,
    );

    it("inside a tunnel the Harpoc CA intercepts: the token is written into the path, and the echoed URL reaches the client with [REDACTED] in both its spellings", async () => {
      const sent = upstream?.requests.length ?? 0;
      const answer = await tunnelGet(proxyPort, upstreamHost(), useToken, caPem, PATH_GET_ME);
      expect(upstream?.requests.length).toBe(sent + 1);
      expect(upstream?.requests[sent]?.url === `/bot${TOKEN}/getMe`).toBe(true);
      expect(upstream?.requests[sent]?.headers["proxy-authorization"] === undefined).toBe(true);
      const body = answer.body;
      expectAbsent(body, TOKEN, "the client's body");
      expectAbsent(body, ENCODED_TOKEN, "the client's body");
      expect(answer.status).toBe(200);
      expect(JSON.parse(body)).toMatchObject({
        ok: true,
        echo: "/bot[REDACTED]/getMe",
        echo_encoded: "%2Fbot[REDACTED]%2FgetMe",
      });

      const row = (await proxyUseRows())[0];
      expect([row?.success, row?.principal_id]).toEqual([true, AGENT]);
      expect(row?.detail).toMatchObject({
        origin: origin(),
        path: PATH_GET_ME,
        status: 200,
        sanitized: true,
        ca_pinned: true,
      });
    }, 60_000);

    it("a long poll the upstream holds 3 s is served under --proxy-head-timeout 5", async () => {
      const sent = upstream?.requests.length ?? 0;
      const started = performance.now();
      const answer = await proxyGet(
        { port: proxyPort },
        `/${upstreamHost()}${PATH_UPDATES}?timeout=3`,
        withToken(),
      );
      const elapsed = performance.now() - started;
      expect(answer.status, answer.body).toBe(200);
      expect(JSON.parse(answer.body)).toStrictEqual({ ok: true, result: [] });
      expect(elapsed).toBeGreaterThanOrEqual(HOLD_MS - HOLD_SLACK_MS);
      expect(upstream?.requests.length).toBe(sent + 1);
      expect(upstream?.requests[sent]?.url === `/bot${TOKEN}/getUpdates?timeout=3`).toBe(true);

      const row = (await proxyUseRows())[0];
      expect(row?.success).toBe(true);
      expect(row?.detail).toMatchObject({ path: PATH_UPDATES, status: 200 });
    }, 60_000);

    it("a path that ends a segment in harpoc:<name> by chance, naming no secret of the vault, is refused with the handle's own 404 SECRET_NOT_FOUND and its failed secret.use row, and nothing reaches the upstream", async () => {
      const seen = upstream?.requests.length;
      const answer = await proxyGet(
        { port: proxyPort },
        `/${upstreamHost()}${CHANCE_PATH}`,
        withToken(),
      );
      expect(answer.status).toBe(404);
      expect((JSON.parse(answer.body) as { error: string }).error).toBe(ErrorCode.SECRET_NOT_FOUND);
      expect(upstream?.requests.length).toBe(seen);

      const row = (await proxyUseRows())[0];
      expect([row?.success, row?.secret_id, row?.principal_id]).toEqual([false, null, AGENT]);
      expect(row?.detail).toMatchObject({
        handle: "secret://draft",
        origin: origin(),
        path: CHANCE_PATH,
        error: ErrorCode.SECRET_NOT_FOUND,
      });
    }, 60_000);

    it("a header placement of the secret opted into the path is refused 403 PROXY_PLACEHOLDER_DENIED under an allowlist entry that admits its URL, its refusal naming the origin alone, with its failed secret.use row, and nothing reaches the upstream", async () => {
      const overPlaceholder = `${origin()}/botharpoc:tg-token/*`;
      // Under the suite's own entry the allowlist would refuse this URL once the pin is gone, a 403
      // as well: only an entry that admits it lets the row go red on the pin.
      await cli(["secret", "allow", HANDLE, "--url", overPlaceholder, "--url", `${origin()}/*`]);
      try {
        const seen = upstream?.requests.length;
        const answer = await proxyGet({ port: proxyPort }, `/${upstreamHost()}/getMe`, {
          ...withToken(),
          authorization: "Bearer harpoc:tg-token",
        });
        expect(upstream?.requests.length).toBe(seen);
        expect(answer.status, answer.body).toBe(403);
        expect(JSON.parse(answer.body)).toStrictEqual({
          error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
          message: `Placeholder refused for ${origin()}: the secret is enabled for a position in the path alone (harpoc secret allow --no-proxy-path lifts it)`,
        });

        const row = (await proxyUseRows())[0];
        expect([row?.success, row?.principal_id]).toEqual([false, AGENT]);
        expect(row?.detail).toEqual({
          context: "proxy",
          method: "GET",
          origin: origin(),
          path: "/getMe",
          error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
          interface: "proxy",
        });
      } finally {
        await cli(["secret", "allow", HANDLE, "--url", overPlaceholder]);
      }
    }, 60_000);
  });

  describe("a daemon with --proxy-log and --proxy-head-timeout 1", () => {
    let proxyPort = 0;

    beforeAll(async () => {
      const started = await startDaemon(["--proxy-log", "--proxy-head-timeout", "1"]);
      proxyPort = started.port;
    }, 60_000);

    it("the long poll the upstream holds 3 s is cut: 502 PROXY_UPSTREAM_FAILED (timeout) no earlier than the head limit allows, and a failed secret.use row", async () => {
      const sent = upstream?.requests.length ?? 0;
      const started = performance.now();
      const answer = await proxyGet(
        { port: proxyPort },
        `/${upstreamHost()}${PATH_UPDATES}?timeout=3`,
        withToken(),
      );
      const elapsed = performance.now() - started;
      expect(answer.status, answer.body).toBe(502);
      expect(JSON.parse(answer.body)).toStrictEqual({
        error: ErrorCode.PROXY_UPSTREAM_FAILED,
        message: `Egress proxy upstream request failed (timeout): ${origin()}`,
      });
      expect(elapsed).toBeGreaterThanOrEqual(HEAD_LIMIT_FLOOR_MS);
      expect(upstream?.requests.length).toBe(sent + 1);
      expect(upstream?.requests[sent]?.url === `/bot${TOKEN}/getUpdates?timeout=3`).toBe(true);

      const row = (await proxyUseRows())[0];
      expect(row?.success).toBe(false);
      expect(row?.detail).toMatchObject({
        path: PATH_UPDATES,
        error: ErrorCode.PROXY_UPSTREAM_FAILED,
      });
    }, 60_000);
  });

  it("the bot token, as written and encoded, is in no row and no journal line: each served request has its secret.use row and its --proxy-log line, and neither spelling is in the whole trail or any daemon's whole output", async () => {
    const bySocket = process.platform === "win32" ? 0 : 1;
    const served = (await proxyUseRows()).filter((row) => row.success);
    expect(served.map((row) => row.detail?.["path"])).toEqual([
      PATH_UPDATES,
      ...Array.from({ length: 2 + bySocket }, () => PATH_GET_ME),
    ]);
    expect(served.filter((row) => row.detail?.["tokenless"] === true)).toHaveLength(bySocket);
    const journal = daemons.map((server) => [
      server.stderrSoFar().match(servedLine(""))?.length ?? 0,
      server.stderrSoFar().match(servedLine(" tokenless=socket"))?.length ?? 0,
    ]);
    expect(journal).toEqual([
      [served.length - bySocket, bySocket],
      [0, 0],
    ]);

    const trail = await cli(["audit", "--limit", "500", "--json"]);
    const swept = [
      trail,
      ...daemons.flatMap((server) => [server.stdoutSoFar(), server.stderrSoFar()]),
      ...outputs,
    ];
    for (const text of swept) {
      expectAbsent(text, TOKEN, "a swept output");
      expectAbsent(text, ENCODED_TOKEN, "a swept output");
      expectAbsent(text, useToken, "a swept output");
    }
  }, 60_000);
});
