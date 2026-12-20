import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import type { Server } from "node:http";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Server as TcpServer } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  envProxyEnv,
  envProxySkipReason,
  probeEnvProxy,
  startProxyRecorder,
} from "@harpoc/test-utils";
import type { ProxyRecorder } from "@harpoc/test-utils";

const SDK_ENTRY = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist", "index.js");
const ROW_TOKEN = "env-proxy-row.bearer";
const CHILD_TIMEOUT_MS = 20_000;
const LISTED = [{ handle: "secret://env-proxy-row", name: "env-proxy-row" }];

/** The built SDK alone, as an embedder loads it: no `@harpoc/core`, whose `undici` may replace node's dispatcher. */
const CHILD = [
  `import { RestClient } from ${JSON.stringify(pathToFileURL(SDK_ENTRY).href)};`,
  "const client = new RestClient({ baseUrl: process.env.ROW_BASE_URL, token: process.env.ROW_TOKEN });",
  "process.stdout.write(JSON.stringify(await client.listSecrets().catch((err) => ({ failed: err.code }))));",
].join("\n");

interface Received {
  method: string | undefined;
  url: string | undefined;
  authorization: string | undefined;
}

describe("RestClient under NODE_USE_ENV_PROXY=1 (a child node on the built SDK)", () => {
  let recorder: ProxyRecorder;
  let target: Server;
  let targetBase: string;
  let tlsTarget: TcpServer;
  let tlsPort: number;
  let skipReason: string | undefined;
  const received: Received[] = [];
  let tlsConnections = 0;

  function listSecretsInChild(baseUrl: string): Promise<unknown> {
    return new Promise((resolvePromise, rejectPromise) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", CHILD],
        {
          env: { ...envProxyEnv(recorder.url), ROW_BASE_URL: baseUrl, ROW_TOKEN },
          timeout: CHILD_TIMEOUT_MS,
          windowsHide: true,
        },
        (err, out) => {
          if (err === null) resolvePromise(JSON.parse(out));
          else rejectPromise(err);
        },
      );
    });
  }

  beforeAll(async () => {
    expect(existsSync(SDK_ENTRY)).toBe(true);
    recorder = await startProxyRecorder();
    skipReason = envProxySkipReason(await probeEnvProxy());
    target = createServer((req, res) => {
      received.push({ method: req.method, url: req.url, authorization: req.headers.authorization });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: LISTED }));
    });
    await new Promise<void>((resolvePromise) => {
      target.listen(0, "127.0.0.1", resolvePromise);
    });
    targetBase = `http://127.0.0.1:${String((target.address() as AddressInfo).port)}`;
    tlsTarget = createTcpServer((socket) => {
      tlsConnections += 1;
      socket.on("error", () => undefined);
      socket.destroy();
    });
    await new Promise<void>((resolvePromise) => {
      tlsTarget.listen(0, "127.0.0.1", resolvePromise);
    });
    tlsPort = (tlsTarget.address() as AddressInfo).port;
  }, 30_000);

  beforeEach(() => {
    recorder.seen.length = 0;
  });

  afterAll(async () => {
    await recorder.close();
    await new Promise<void>((resolvePromise) => {
      target.closeAllConnections();
      target.close(() => resolvePromise());
    });
    await new Promise<void>((resolvePromise) => {
      tlsTarget.close(() => resolvePromise());
    });
  });

  it("listSecrets on an http: base URL reaches the server itself with the bearer, and the proxy the environment names receives nothing", async (ctx) => {
    if (skipReason !== undefined) return ctx.skip(skipReason);
    const answer = await listSecretsInChild(targetBase);

    expect({ proxy: recorder.seen, answer }).toEqual({ proxy: [], answer: LISTED });
    expect(received).toEqual([
      { method: "GET", url: "/api/v1/secrets", authorization: `Bearer ${ROW_TOKEN}` },
    ]);
  }, 30_000);

  it("listSecrets on an https: base URL goes through fetch to the proxy the environment names, a CONNECT to the server and a TLS hello inside, no bearer in the clear", async (ctx) => {
    if (skipReason !== undefined) return ctx.skip(skipReason);
    const answer = await listSecretsInChild(`https://127.0.0.1:${String(tlsPort)}`);

    expect({ proxy: recorder.seen, connections: tlsConnections }).toEqual({
      proxy: [`CONNECT 127.0.0.1:${String(tlsPort)} HTTP/1.1`, "TLS hello"],
      connections: 0,
    });
    expect(answer).toEqual({ failed: "CONNECTION_REFUSED" });
  }, 30_000);
});
