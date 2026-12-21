import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectAbsent } from "@harpoc/test-utils";
import { proxyGet } from "./helpers/proxy-get.js";
import type { ProxyAnswer } from "./helpers/proxy-get.js";
import { runCli, startCliServerOnFreePort } from "./helpers/spawn-cli.js";
import type { CliServer } from "./helpers/spawn-cli.js";
import { TLS_SERVER_CA_PEM, startTlsServer } from "./helpers/tls-server.js";
import type { TlsServer } from "./helpers/tls-server.js";

/**
 * The egress proxy's own requests on the built CLI's `server start --proxy`, a real vault and a
 * scripted TLS upstream on 127.0.0.1 whose CA the secret pins (`secret connection --http-ca`) and
 * the daemon trusts (`NODE_EXTRA_CA_CERTS`, for a pass-through): the kept response headers read
 * back with nothing sent upstream, the check before and after `secret allow … --proxy` run as
 * another process, both on a trusted socket without a token off win32, an own request misrouted
 * behind a host prefix and in absolute form, and the rows and `--proxy-log` lines they leave.
 * The tunnelled form of a misrouted own request is `egress-proxy`'s own suite's
 * (`proxy.own-requests.test.ts`): this daemon holds no Harpoc CA.
 */

const PASSWORD = "egress-proxy-own-master-pw-1";
const ARGON2_TIMEOUT_MS = 110_000;
const AGENT = "agent-own";
const VALUE = "own-fixture-key-9d3f";
const CHECK_VALUE = "own-check-key-2a71";
const PLACEHOLDER = "harpoc:api-key";
const KEPT_ENTRY = "x-ratelimit-*";
const KEPT_STEM = "x-ratelimit-";
const REMAINING_NAME = "x-ratelimit-remaining";
const LIMIT_NAME = "x-ratelimit-limit";
const REMAINING = "rl-remaining-4917";
const LIMIT = "rl-limit-5000";
const UNNAMED = "req-id-8c2e";
const UPSTREAM_BODY = "upstream";
const PROXY_READY = /\[harpoc\] egress proxy listening on http:\/\/127\.0\.0\.1:(\d+)/;

interface AuditRow {
  id: number;
  event_type: string;
  secret_id: string | null;
  principal_id: string | null;
  success: boolean;
  detail: Record<string, unknown> | null;
}

interface KeptRecord {
  headers: Record<string, { value: string; at: number; status: number }>;
  omitted: string[];
}

interface Verdict {
  allowed: boolean;
  error?: string;
  policy_updated_at?: number;
}

const readPath = (handle: string): string =>
  `/.harpoc/response-headers?${new URLSearchParams({ secret: handle }).toString()}`;
const checkPath = (handle: string, url: string): string =>
  `/.harpoc/check?${new URLSearchParams({ secret: handle, url }).toString()}`;

describe("the egress proxy's own requests on the built CLI (server start --proxy)", () => {
  let root = "";
  let vaultDir = "";
  let runtimeDir = "";
  let upstream: TlsServer | undefined;
  let daemon: CliServer | undefined;
  let proxyPort = 0;
  let useToken = "";
  let keptAt = 0;
  const outputs: string[] = [];

  const upstreamHost = (): string => `127.0.0.1:${String(upstream?.port)}`;
  const quotaUrl = (): string => `https://${upstreamHost()}/v1/quota`;
  const trustedSocket = (): string => join(runtimeDir, AGENT, "proxy-trusted.sock");
  const withToken = (): Record<string, string> => ({
    "proxy-authorization": `Bearer ${useToken}`,
  });
  const prefixed = (line: string): string => `/${upstreamHost()}${line}`;
  const absolute = (line: string): string => `http://${upstreamHost()}${line}`;
  const servedLine = (): RegExp =>
    new RegExp(
      `^\\[audit\\] proxy GET https://${upstreamHost().replaceAll(".", "\\.")} → 200 principal=${AGENT} secret=secret://api-key\\r?$`,
      "gm",
    );

  async function cli(args: string[], stdin?: string, timeoutMs?: number): Promise<string> {
    const run = await runCli(args, { vaultDir, stdin, timeoutMs });
    outputs.push(run.stdout, run.stderr);
    expect(run.code, `${args.join(" ")}: ${run.stderr}`).toBe(0);
    return run.stdout;
  }

  const auditText = (event: string): Promise<string> =>
    cli(["audit", "--event", event, "--limit", "500", "--json"]);

  async function auditRows(event: string): Promise<AuditRow[]> {
    return JSON.parse(await auditText(event)) as AuditRow[];
  }

  function ownAnswer(answer: ProxyAnswer): unknown {
    expect(answer.status, answer.body).toBe(200);
    expect(answer.headers["cache-control"]).toBe("no-store");
    expect(answer.headers["content-type"]).toBe("application/json");
    return JSON.parse(answer.body);
  }

  beforeAll(async () => {
    // A short prefix: the trusted socket's path stays within darwin's 103 bytes under a macOS
    // runner's temporary directory.
    root = mkdtempSync(join(tmpdir(), "harpoc-pown-"));
    vaultDir = join(root, "vault");
    mkdirSync(vaultDir);
    const caFile = join(root, "upstream-ca.pem");
    writeFileSync(caFile, TLS_SERVER_CA_PEM);
    if (process.platform !== "win32") {
      runtimeDir = join(root, "run");
      mkdirSync(join(runtimeDir, AGENT), { recursive: true });
      chmodSync(runtimeDir, 0o750);
      chmodSync(join(runtimeDir, AGENT), 0o750);
    }
    upstream = await startTlsServer((req, res) => {
      if (req.url === "/v1/quota") {
        res.writeHead(200, {
          "content-type": "text/plain",
          [REMAINING_NAME]: REMAINING,
          [LIMIT_NAME]: LIMIT,
          "x-request-id": UNNAMED,
        });
        res.end("quota");
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(UPSTREAM_BODY);
    });

    // init leaves the vault unlocked with a session file, which the memory-session daemon loads.
    await cli(["init"], `${PASSWORD}\n${PASSWORD}\n`, ARGON2_TIMEOUT_MS);
    await cli(["agent", "register", AGENT]);
    await cli(["secret", "set", "api-key"], `${VALUE}\n`);
    await cli([
      "secret",
      "allow",
      "secret://api-key",
      "--url",
      `https://${upstreamHost()}/*`,
      "--proxy",
      "--keep-response-header",
      KEPT_ENTRY,
    ]);
    await cli(["secret", "connection", "secret://api-key", "--http-ca", caFile]);
    await cli(["secret", "set", "check-key"], `${CHECK_VALUE}\n`);
    await cli(["secret", "allow", "secret://check-key", "--url", `https://${upstreamHost()}/*`]);
    for (const handle of ["secret://api-key", "secret://check-key"]) {
      await cli([
        "policy",
        "grant",
        handle,
        "--principal-type",
        "agent",
        "--principal-id",
        AGENT,
        "--permissions",
        "use",
      ]);
    }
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

    // The trusted socket is a Unix socket: the option is refused on Windows.
    const trustSocket =
      process.platform === "win32"
        ? []
        : [
            "--runtime-dir",
            runtimeDir,
            "--proxy-trust-socket",
            `agent=${AGENT},secrets=api-key+check-key`,
          ];
    const started = await startCliServerOnFreePort(
      (port) => [
        "server",
        "start",
        "--proxy",
        "--proxy-port",
        String(port),
        "--session",
        "memory",
        "--proxy-log",
        ...trustSocket,
      ],
      {
        vaultDir,
        env: { ...process.env, NODE_EXTRA_CA_CERTS: caFile },
        ready: (server) => server.waitForStderr(PROXY_READY),
      },
    );
    daemon = started.server;
    proxyPort = started.port;
  }, 180_000);

  afterAll(async () => {
    try {
      await daemon?.stop();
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

  it("a kept header read back over the TCP listener with a token: the named headers of the brokered answer, each with its time and status, none unnamed, and the upstream's request count unchanged by the read", async () => {
    const before = Date.now();
    const brokered = await proxyGet({ port: proxyPort }, `/${upstreamHost()}/v1/quota`, {
      ...withToken(),
      authorization: `Bearer ${PLACEHOLDER}`,
    });
    expect(brokered.status).toBe(200);
    const seen = upstream?.requests.length;
    expect(seen).toBe(1);
    expect(upstream?.requests[0]?.headers.authorization === `Bearer ${VALUE}`).toBe(true);

    const read = ownAnswer(
      await proxyGet({ port: proxyPort }, readPath("secret://api-key"), withToken()),
    ) as KeptRecord;
    const after = Date.now();

    expect(upstream?.requests.length).toBe(seen);
    keptAt = read.headers[REMAINING_NAME]?.at ?? 0;
    expect(read).toStrictEqual({
      headers: {
        [LIMIT_NAME]: { value: LIMIT, at: keptAt, status: 200 },
        [REMAINING_NAME]: { value: REMAINING, at: keptAt, status: 200 },
      },
      omitted: [],
    });
    expect(keptAt).toBeGreaterThanOrEqual(before);
    expect(keptAt).toBeLessThanOrEqual(after);
  }, 60_000);

  it("a check answers PROXY_PLACEHOLDER_DENIED before harpoc secret allow … --proxy is run as another process and allowed after it, with a later policy_updated_at; nothing goes upstream", async () => {
    const seen = upstream?.requests.length;
    const refused = ownAnswer(
      await proxyGet({ port: proxyPort }, checkPath("secret://check-key", quotaUrl()), withToken()),
    ) as Verdict;
    expect(refused).toStrictEqual({
      allowed: false,
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      policy_updated_at: expect.any(Number),
    });

    await cli(["secret", "allow", "secret://check-key", "--proxy"]);

    const allowed = ownAnswer(
      await proxyGet({ port: proxyPort }, checkPath("secret://check-key", quotaUrl()), withToken()),
    ) as Verdict;
    expect(allowed).toStrictEqual({ allowed: true, policy_updated_at: expect.any(Number) });
    expect(allowed.policy_updated_at).toBeGreaterThan(refused.policy_updated_at as number);
    expect(upstream?.requests.length).toBe(seen);
  }, 60_000);

  // The trusted socket is a Unix socket: the proxy and the option refuse it on Windows.
  it.skipIf(process.platform === "win32")(
    "on a trusted socket without a token: the consumer reads the record its token's requests drew and is answered a check, nothing going upstream",
    async () => {
      const seen = upstream?.requests.length;
      const read = ownAnswer(
        await proxyGet({ socketPath: trustedSocket() }, readPath("secret://api-key"), {}),
      ) as KeptRecord;
      expect(read).toStrictEqual({
        headers: {
          [LIMIT_NAME]: { value: LIMIT, at: keptAt, status: 200 },
          [REMAINING_NAME]: { value: REMAINING, at: keptAt, status: 200 },
        },
        omitted: [],
      });

      const verdict = ownAnswer(
        await proxyGet(
          { socketPath: trustedSocket() },
          checkPath("secret://check-key", quotaUrl()),
          {},
        ),
      ) as Verdict;
      expect(verdict).toStrictEqual({ allowed: true, policy_updated_at: expect.any(Number) });
      expect(upstream?.requests.length).toBe(seen);
    },
    60_000,
  );

  it.each([
    ["the read", "behind a host prefix", () => readPath("secret://api-key"), prefixed],
    [
      "the check",
      "behind a host prefix",
      () => checkPath("secret://api-key", quotaUrl()),
      prefixed,
    ],
    ["the read", "in absolute form", () => readPath("secret://api-key"), absolute],
    ["the check", "in absolute form", () => checkPath("secret://api-key", quotaUrl()), absolute],
  ])(
    "%s sent %s is an upstream request: it reaches the upstream as written with no credential, one proxy.pass row",
    async (_title, _form, line, misrouted) => {
      const passesBefore = (await auditRows(AuditEventType.PROXY_PASS)).length;
      const sent = upstream?.requests.length ?? 0;
      const answer = await proxyGet({ port: proxyPort }, misrouted(line()), withToken());
      expect(upstream?.requests.length).toBe(sent + 1);
      const seen = upstream?.requests[sent];
      expectAbsent(seen?.url, VALUE, "the misrouted request's target");
      expectAbsent(JSON.stringify(seen?.headers), VALUE, "the misrouted request's fields");
      expect(answer.status).toBe(200);
      expect(answer.body).toBe(UPSTREAM_BODY);
      expect(seen?.url).toBe(line());
      expect(seen?.headers.authorization === undefined).toBe(true);
      expect(seen?.headers["proxy-authorization"] === undefined).toBe(true);

      const passes = await auditRows(AuditEventType.PROXY_PASS);
      expect(passes.length - passesBefore).toBe(1);
      expect(passes[0]).toMatchObject({
        secret_id: null,
        principal_id: AGENT,
        success: true,
        detail: { operation: `GET https://${upstreamHost()}`, interface: "proxy" },
      });
    },
    60_000,
  );

  it("the trail holds one secret.read row a read, kept response_headers with a count and no header name or value, and one secret.check row a check; no value, kept value or token reaches the trail or the daemon's output, the --proxy-log line of the request that drew the kept headers included", async () => {
    const readText = await auditText(AuditEventType.SECRET_READ);
    for (const needle of [REMAINING_NAME, LIMIT_NAME, REMAINING, LIMIT]) {
      expectAbsent(readText, needle, "the secret.read rows");
    }
    const bySocket =
      process.platform === "win32" ? [] : [{ tokenless: true, trusted_by: "socket" }];
    const reads = (JSON.parse(readText) as AuditRow[]).filter(
      (row) => row.detail?.["kept"] === "response_headers",
    );
    const kept = { handle: "secret://api-key", kept: "response_headers", count: 2 };
    expect(reads.map((row) => [row.success, row.principal_id, row.detail])).toEqual([
      ...bySocket.map((way) => [true, AGENT, { ...kept, interface: "proxy", ...way }]),
      [true, AGENT, { ...kept, interface: "proxy" }],
    ]);
    expect(reads.every((row) => row.secret_id !== null)).toBe(true);

    const checks = await auditRows(AuditEventType.SECRET_CHECK);
    const request = {
      context: "proxy",
      method: "GET",
      origin: `https://${upstreamHost()}`,
      path: "/v1/quota",
    };
    expect(checks.map((row) => [row.success, row.principal_id, row.detail])).toEqual([
      ...bySocket.map((way) => [true, AGENT, { ...request, interface: "proxy", ...way }]),
      [true, AGENT, { ...request, interface: "proxy" }],
      [false, AGENT, { ...request, error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" }],
    ]);
    expect(new Set(checks.map((row) => row.secret_id)).size).toBe(1);
    expect(checks[0]?.secret_id === reads[0]?.secret_id).toBe(false);

    const trail = await cli(["audit", "--limit", "500", "--json"]);
    const server = daemon as CliServer;
    expect(server.stderrSoFar().match(servedLine())?.length ?? 0).toBe(1);
    for (const text of [server.stdoutSoFar(), server.stderrSoFar(), trail]) {
      expectAbsent(text, KEPT_STEM, "the daemon's output or the trail");
    }
    const swept = [server.stdoutSoFar(), server.stderrSoFar(), trail, ...outputs];
    for (const text of swept) {
      for (const needle of [VALUE, CHECK_VALUE, REMAINING, LIMIT, useToken]) {
        expectAbsent(text, needle, "a swept output");
      }
    }
  }, 60_000);
});
