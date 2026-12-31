import { createServer } from "node:http";
import type { Server } from "node:http";
import { createServer as createTcpServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import { ErrorCode, MAX_HTTP_RESPONSE_BYTES, readBodyCapped } from "@harpoc/shared";
import type { CappedBodyRead, HttpResult, ResponseMode } from "@harpoc/shared";
import type { MockInstance } from "vitest";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { AuditLogger } from "../audit/audit-logger.js";
import { handedOut, resetHandedOut } from "../__fixtures__/plaintext-recorder.js";
import { capForms } from "./__fixtures__/cap-walk.js";
import { httpInjector } from "./__fixtures__/key-exchange.js";
import { applyInjectionConfig } from "./http-injector.js";
import { validateUrl } from "./url-validator.js";
import { allZero, copiesOf, expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return { ...actual, validateUrl: vi.fn(actual.validateUrl) };
});

vi.mock("../crypto/plaintext.js", async (importOriginal) =>
  (await import("../__fixtures__/plaintext-recorder.js")).plaintextRecorder(importOriginal),
);

vi.mock("@harpoc/shared", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@harpoc/shared")>();
  return { ...actual, readBodyCapped: vi.fn(actual.readBodyCapped) };
});

let server: Server;
let baseUrl: string;
const requestPaths: string[] = [];
const rows: unknown[] = [];
const logger = {
  log: (o: unknown) => {
    rows.push(o);
    return 1;
  },
} as unknown as AuditLogger;
const HEADER_ECHO_TOKEN = "header-echo-token-value";
const ECHOED_CREDENTIAL = "echo-me-token-value";
const HEAD_REQUEST_TOKEN = "head-token";
const ABORT_TOKEN = "abort-probe-token";
const WARNING_TOKEN = "warning-origin-token";
const WARNING_TOKEN_HEX = Buffer.from(WARNING_TOKEN).toString("hex");
const VAL_TOKEN = "val";
const REDIRECT_TOKEN = "token";
const SHAPE_TOKEN = "shape-tok";
const BASIC_CREDENTIAL = "user:pass";
const BASIC_HEADER = `Basic ${Buffer.from(BASIC_CREDENTIAL).toString("base64")}`;
const VIEW_TOKEN = "zq-view-decoded-token";
const REFUSAL_CREDENTIAL = "sk-live-refusal-9f3a2b7c1d4e5f60";
const STRIP_CREDENTIAL = "sk-live-strip-4c8e1a90fb27d635";
const CAP_TOKEN = "cap-tok";
const QUERY_TOKEN = "query-val";
const QUERY_PASSWORD = "p@ss w(o)rd!~x";
const QUERY_PASSWORD_SENT = "p%40ss+w%28o%29rd%21%7Ex";
const HEADER_NAME_TOKEN = "S3CRET-TOKEN-xyz";
// Each form the redaction seeks of this value is a header-name token, and each but the upper-case hex and the query form stands HTTP's lower-casing.
const NAME_ECHO_TOKEN = "rowso$winzi~joyvon";
const NAME_FORMS = ["raw", "base64", "base64url", "hex", "upper-case hex", "percent"] as const;
const MIXED_CASE_NAME_TOKEN = "Kd9xQ-mW2rT_vB7nLp4Z";
const PUT_TOKEN = "put-key";
const POST_TOKEN = "post-token";
const BEARER_TOKEN = "my-token";
const CUSTOM_HEADER_TOKEN = "key-123";
const DELETE_TOKEN = "delete-token";
const ONE_LETTER = "e";
const HOP_HOST = "localhost";
const LATE_BODY_END_MS = 10_000;

// The recording logger is module-scoped, so every case that reads `rows.at(-1)`
// starts from an empty log — no row may be load-bearing across cases.
beforeEach(() => {
  rows.length = 0;
});

afterEach(() => {
  resetHandedOut();
});

/** Listen on a loopback port whose decimal digits do not hold `digits`. */
async function listenAvoiding(target: Server, digits: string): Promise<number> {
  for (;;) {
    await new Promise<void>((resolve) => {
      target.listen(0, "127.0.0.1", () => resolve());
    });
    const { port } = target.address() as AddressInfo;
    if (!String(port).includes(digits)) return port;
    await new Promise<void>((resolve) => {
      target.close(() => resolve());
    });
  }
}

async function rejectionOf(promise: Promise<unknown>): Promise<Error> {
  const err = await promise.then(
    () => undefined,
    (e: unknown) => e as Error,
  );
  if (err === undefined) throw new Error("expected the call to reject");
  return err;
}

beforeAll(async () => {
  server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", `http://localhost`);
    requestPaths.push(url.pathname);

    if (url.pathname === "/echo") {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const auth = req.headers["authorization"] ?? "";
        const custom = req.headers["x-api-key"] ?? "";
        const queryKey = url.searchParams.get("api_key") ?? "";
        const body = chunks.length > 0 ? Buffer.concat(chunks).toString("utf8") : undefined;
        const contentType = req.headers["content-type"] ?? "";

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            authorization: auth,
            custom_header: custom,
            query_key: queryKey,
            method: req.method,
            body,
            content_type: contentType,
          }),
        );
      });
      return;
    }

    if (url.pathname === "/echo-request-line") {
      res.writeHead(200, { "Content-Type": "application/json", "X-Request-Url": req.url ?? "" });
      res.end(JSON.stringify({ request: `${req.method ?? ""} ${req.url ?? ""} HTTP/1.1` }));
      return;
    }

    if (url.pathname === "/echo-header") {
      const auth = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
      res.writeHead(200, {
        "Content-Type": "application/json",
        "X-Echo": auth,
        "X-Echo-Method": req.method ?? "",
      });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (url.pathname === "/status") {
      const code = parseInt(url.searchParams.get("code") ?? "200", 10);
      if (code === 204) {
        res.writeHead(204);
        res.end();
      } else {
        res.writeHead(code, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: code }));
      }
      return;
    }

    if (url.pathname === "/redirect") {
      res.writeHead(302, {
        Location: `http://localhost:${(server.address() as { port: number }).port}/echo`,
      });
      res.end();
      return;
    }

    if (url.pathname === "/redirect-same") {
      res.writeHead(302, {
        Location: `http://127.0.0.1:${(server.address() as { port: number }).port}/echo`,
      });
      res.end();
      return;
    }

    if (url.pathname === "/redirect-private") {
      res.writeHead(302, { Location: "https://10.0.0.1/steal" });
      res.end();
      return;
    }

    // Cross-origin hop that carries the incoming query string along, the way a
    // real endpoint preserving its parameters across a redirect would. Without
    // it the injected query parameter is dropped by the hop's own Location and
    // the strip in http-injector.ts is never exercised.
    if (url.pathname === "/redirect-keep-query") {
      const port = (server.address() as { port: number }).port;
      res.writeHead(302, {
        Location: `http://localhost:${port}/echo?${url.searchParams.toString()}`,
      });
      res.end();
      return;
    }

    if (url.pathname === "/redirect-hex-host") {
      const port = (server.address() as { port: number }).port;
      res.writeHead(302, {
        Location: `http://${WARNING_TOKEN_HEX}.example.net:${port}/status?code=200`,
      });
      res.end();
      return;
    }

    // Hostile endpoint: reflects the credential it just received back into the
    // Location header of a hop it knows the vault will refuse.
    if (url.pathname === "/redirect-echo-credential") {
      const auth = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
      const custom = String(req.headers["x-api-key"] ?? "");
      const stolen = auth || custom || url.searchParams.get("api_key") || "nothing";
      res.writeHead(302, { Location: `https://10.0.0.1/leak/${encodeURIComponent(stolen)}` });
      res.end();
      return;
    }

    // Reflects the credential into the *hostname* of the refused hop, where
    // reporting the origin alone does not remove it — only redaction does.
    if (url.pathname === "/redirect-echo-credential-host") {
      const auth = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
      res.writeHead(302, { Location: `http://${auth.toLowerCase()}.invalid/` });
      res.end();
      return;
    }

    // Same, but the refused hop is a non-allowlisted public host rather than a
    // private one — exercises the url_allowlist branch.
    if (url.pathname === "/redirect-echo-credential-allowlist") {
      const auth = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
      res.writeHead(302, { Location: `https://8.8.8.8/leak/${encodeURIComponent(auth)}` });
      res.end();
      return;
    }

    // Same, but the unclosed bracket makes a Location the URL parser refuses.
    if (url.pathname === "/redirect-echo-credential-unparsable") {
      const auth = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
      res.writeHead(302, { Location: `http://[${auth}` });
      res.end();
      return;
    }

    // Same-origin redirect chain: /chain/N hops down to /chain/1, which points
    // at /chain-end. MAX_REDIRECTS is 5, so /chain/6 exhausts the budget and the
    // hop out of /chain/1 is refused before it executes.
    const chainStep = /^\/chain\/(\d+)$/.exec(url.pathname);
    if (chainStep) {
      const step = parseInt(chainStep[1] as string, 10);
      const next = step > 1 ? `/chain/${String(step - 1)}` : "/chain-end";
      res.writeHead(302, {
        Location: `http://127.0.0.1:${(server.address() as { port: number }).port}${next}`,
      });
      res.end();
      return;
    }

    if (url.pathname === "/chain-end") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ chain: "end" }));
      return;
    }

    if (url.pathname === "/slow") {
      // Don't respond — simulate timeout
      return;
    }

    // The body ends at LATE_BODY_END_MS, past the rows' bound on their elapsed time, so a read that waits for it reds them.
    if (url.pathname === "/redirect-late-body" || url.pathname === "/redirect-late-body-bare") {
      res.writeHead(
        302,
        url.pathname === "/redirect-late-body" ? { Location: `${baseUrl}/echo` } : {},
      );
      res.write("first chunk");
      const end = setTimeout(() => res.end("last chunk"), LATE_BODY_END_MS);
      res.once("close", () => clearTimeout(end));
      return;
    }

    if (url.pathname === "/big") {
      const bytes = parseInt(url.searchParams.get("bytes") ?? "0", 10);
      // `declared=<n>` announces an arbitrary body size, independent of how
      // many bytes are actually sent — which is what isolates the
      // Content-Length pre-check from the streamed guard.
      const contentLength = url.searchParams.get("declared") ?? undefined;
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      res.writeHead(
        200,
        contentLength !== undefined
          ? { "Content-Type": "text/plain", "Content-Length": contentLength }
          : { "Content-Type": "text/plain" },
      );
      let sent = 0;
      const pump = (): void => {
        while (sent < bytes) {
          const n = Math.min(chunk.length, bytes - sent);
          sent += n;
          if (!res.write(chunk.subarray(0, n))) {
            res.once("drain", pump);
            return;
          }
        }
        res.end();
      };
      pump();
      return;
    }

    res.writeHead(404);
    res.end("Not Found");
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as { port: number };
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(() => {
  server.close();
});

describe("HttpInjector", () => {
  const injector = httpInjector(null);
  const port = () => new URL(baseUrl).port;

  // The placement pins below read the credential back off the wire, so each
  // asks for `full` — the injector redacts its own result under every other
  // mode, which would leave nothing for a placement to match.
  describe("bearer injection", () => {
    it("injects Bearer token in Authorization header", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(BEARER_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(`Bearer ${BEARER_TOKEN}`);
    });
  });

  describe("header injection", () => {
    it("injects value in custom header", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(CUSTOM_HEADER_TOKEN)),
        { type: "header", header_name: "X-Api-Key" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.custom_header).toBe(CUSTOM_HEADER_TOKEN);
    });

    it("refuses header_name __proto__ INVALID_INJECTION_CONFIG before any request, with a failed row", async () => {
      const audited = httpInjector(logger);
      const before = requestPaths.length;
      const err = await expectVaultError(
        () =>
          audited.executeWithSecret(
            { method: "GET", url: `${baseUrl}/echo` },
            new Uint8Array(Buffer.from(HEADER_NAME_TOKEN)),
            { type: "header", header_name: "__proto__" },
          ),
        ErrorCode.INVALID_INJECTION_CONFIG,
      );
      expect(err.message).toBe("header_name must not be __proto__");
      expect(requestPaths.length).toBe(before);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        eventType: "secret.use",
        success: false,
        detail: {
          context: "http",
          error: ErrorCode.INVALID_INJECTION_CONFIG,
          injection_type: "header",
        },
      });
    });

    it.each(["constructor", "prototype", "__PROTO__", "__proto__x", "x__proto__"])(
      "places header_name %s as an own header carrying the value (control)",
      (name) => {
        const { headers } = applyInjectionConfig(
          new URL(`${baseUrl}/echo`),
          {},
          { type: "header", header_name: name },
          new Uint8Array(Buffer.from(HEADER_NAME_TOKEN)),
        );
        expect(Object.keys(headers)).toEqual([name]);
        expect(headers[name]).toBe(HEADER_NAME_TOKEN);
      },
    );
  });

  describe("query injection", () => {
    it("injects value as query parameter", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(QUERY_TOKEN)),
        { type: "query", query_param: "api_key" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.query_key).toBe(QUERY_TOKEN);
    });

    it("redacts the credential as it was sent where the endpoint echoes the request's URL, in the body and in a header, and marks the row sanitized", async () => {
      const response = await httpInjector(logger).executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo-request-line` },
        new Uint8Array(Buffer.from(QUERY_PASSWORD)),
        { type: "query", query_param: "api_key" },
      );

      expectAbsent(response.body, QUERY_PASSWORD_SENT);
      expectAbsent(response.headers?.["x-request-url"], QUERY_PASSWORD_SENT);
      expect(response.status).toBe(200);
      expect(response.body).toBe(
        '{"request":"GET /echo-request-line?api_key=[REDACTED] HTTP/1.1"}',
      );
      expect(response.headers?.["x-request-url"]).toBe("/echo-request-line?api_key=[REDACTED]");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
    });
  });

  describe("basic_auth injection", () => {
    it("injects Basic auth header", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(BASIC_CREDENTIAL)),
        { type: "basic_auth" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(`Basic ${Buffer.from(BASIC_CREDENTIAL).toString("base64")}`);
    });

    it.each([
      { hex: "753afffe61", header: "Basic dTrvv73vv71h" },
      { hex: "613aeda08062", header: "Basic YTrvv73vv73vv71i" },
    ])(
      "encodes the pair of a value that is no UTF-8 from its decoded text, as sent today: $hex reaches the wire as $header",
      async ({ hex, header }) => {
        const response = await injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
          new Uint8Array(Buffer.from(hex, "hex")),
          { type: "basic_auth" },
        );

        const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
        expect(body.authorization).toBe(header);
      },
    );
  });

  describe("the value's text is read through a view and encoded into buffers of the injector's own", () => {
    let from: MockInstance<typeof Buffer.from>;

    beforeEach(() => {
      resetHandedOut();
      vi.mocked(readBodyCapped).mockClear();
      from = vi.spyOn(Buffer, "from");
    });

    afterEach(() => {
      from.mockRestore();
    });

    it("a use that succeeds: no Buffer.from took the value", async () => {
      const value = new TextEncoder().encode(VIEW_TOKEN);

      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo` },
        value,
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      expect(copiesOf(from, value)).toHaveLength(0);
    });

    it("a use whose error is passed on: no Buffer.from took the value", async () => {
      const value = new TextEncoder().encode(VIEW_TOKEN);

      await expectVaultError(
        () =>
          injector.executeWithSecret({ method: "GET", url: `${baseUrl}/echo` }, value, {
            type: "header",
            header_name: "__proto__",
          }),
        ErrorCode.INVALID_INJECTION_CONFIG,
      );

      expect(copiesOf(from, value)).toHaveLength(0);
    });

    it("a basic_auth pair is encoded into one buffer of its own, zero once the call settles, and no Buffer.from took the pair", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new TextEncoder().encode(BASIC_CREDENTIAL),
        { type: "basic_auth" },
      );

      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(BASIC_HEADER);
      const handed = handedOut();
      expect(handed).toHaveLength(1);
      expect(handed.map((bytes) => bytes.length)).toEqual([BASIC_CREDENTIAL.length]);
      expect(allZero(handed[0] as Buffer)).toBe(true);
      expect(from.mock.calls.filter((args) => args[0] === BASIC_CREDENTIAL)).toHaveLength(0);
    });

    it("the answer's assembled bytes are zero once its text is decoded", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new TextEncoder().encode(VIEW_TOKEN),
        { type: "bearer" },
      );

      expect(response.body).toContain(VIEW_TOKEN);
      const reads = vi.mocked(readBodyCapped).mock.results;
      expect(reads).toHaveLength(1);
      const read = (await reads[0]?.value) as CappedBodyRead;
      expect(read.ok).toBe(true);
      const bytes = (read as { bytes: Uint8Array }).bytes;
      expect(bytes.length).toBe(Buffer.byteLength(response.body ?? ""));
      expect(allZero(bytes)).toBe(true);
    });

    it("the answer's body is read under zeroChunks, so each chunk undici handed is zeroed once copied", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new TextEncoder().encode(VIEW_TOKEN),
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      expect(vi.mocked(readBodyCapped).mock.calls.map((args) => args[2])).toEqual([
        { zeroChunks: true },
      ]);
    });
  });

  describe("timeout handling", () => {
    it("returns TIMEOUT error for slow server", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/slow`, timeoutMs: 500 },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBeNull();
      expect(response.error).toBe("TIMEOUT");
    });

    // A connect that never completes — here a listener that accepts
    // the TCP connection and never answers the TLS ClientHello. The abort at
    // `timeout_ms` settles the fetch on time, but it does not reach undici's
    // connector, whose own timer defaults to 10 s; a `close()` of the per-call
    // dispatcher waited for it, so the use settled after ~10.6 s instead of
    // the budget, and the half-open socket was held until that timer fired.
    it("a connect that never completes settles with TIMEOUT within the budget and releases the socket at the budget, not at undici's default connect timer", async () => {
      const sockets = new Set<Socket>();
      let releasedAt: Promise<number> | undefined;
      const blackhole = createTcpServer((socket) => {
        sockets.add(socket);
        // Consumed, never answered: a paused socket holding the unread
        // ClientHello would never emit `end`, so the release could not be seen.
        socket.resume();
        releasedAt ??= new Promise((resolve) =>
          socket.once("close", () => resolve(performance.now())),
        );
        socket.once("close", () => sockets.delete(socket));
      });
      await new Promise<void>((resolve) => blackhole.listen(0, "127.0.0.1", resolve));
      const { port } = blackhole.address() as AddressInfo;
      try {
        const started = performance.now();
        const response = await injector.executeWithSecret(
          { method: "GET", url: `https://127.0.0.1:${port}/x`, timeoutMs: 1_000 },
          new Uint8Array(Buffer.from(VAL_TOKEN)),
          { type: "bearer" },
        );
        const elapsed = performance.now() - started;
        expect(response.status).toBeNull();
        expect(response.error).toBe("TIMEOUT");
        expect(elapsed).toBeLessThan(5_000);
        expect(releasedAt).toBeDefined();
        let guard: NodeJS.Timeout | undefined;
        const released = await Promise.race([
          releasedAt as Promise<number>,
          new Promise<number>((resolve) => {
            guard = setTimeout(() => resolve(Number.POSITIVE_INFINITY), 8_000);
          }),
        ]);
        clearTimeout(guard);
        expect(released - started).toBeLessThan(5_000);
      } finally {
        for (const socket of sockets) socket.destroy();
        await new Promise<void>((resolve, reject) =>
          blackhole.close((err) => (err ? reject(err) : resolve())),
        );
      }
    });

    it("a 3xx without a Location whose body outlasts timeout_ms settles at the deadline: TIMEOUT beside its status, no body, one failed row with the status", async () => {
      const started = performance.now();
      const response = await httpInjector(logger).executeWithSecret(
        { method: "GET", url: `${baseUrl}/redirect-late-body-bare`, timeoutMs: 1_000 },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );
      const elapsed = performance.now() - started;
      expect(response.status).toBe(302);
      expect(response.error).toBe(ErrorCode.TIMEOUT);
      expect(elapsed).toBeLessThan(5_000);
      expect("body" in response).toBe(false);
      expect(rows.at(-1)).toMatchObject({
        success: false,
        detail: { status: 302, error: ErrorCode.TIMEOUT },
      });
    });

    it("a 3xx under the none redirect policy whose body outlasts timeout_ms settles at the deadline: TIMEOUT beside its status, no body, one failed row with the status", async () => {
      const started = performance.now();
      const response = await httpInjector(logger).executeWithSecret(
        { method: "GET", url: `${baseUrl}/redirect-late-body`, timeoutMs: 1_000 },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
        "none",
      );
      const elapsed = performance.now() - started;
      expect(response.status).toBe(302);
      expect(response.error).toBe(ErrorCode.TIMEOUT);
      expect(elapsed).toBeLessThan(5_000);
      expect("body" in response).toBe(false);
      expect(rows.at(-1)).toMatchObject({
        success: false,
        detail: { status: 302, error: ErrorCode.TIMEOUT },
      });
    });
  });

  describe("redirect handling", () => {
    it("follows same-origin redirects by default", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
        { type: "bearer" },
        "same-origin",
      );

      expect(response.status).toBe(200);
    });

    it("returns redirect response with none policy", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/redirect` },
        new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
        { type: "bearer" },
        "none",
      );

      expect(response.status).toBe(302);
    });

    it("rejects a redirect to a private-network target (per-hop SSRF re-validation)", async () => {
      const before = requestPaths.length;
      await expect(
        injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/redirect-private` },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "any",
        ),
      ).rejects.toMatchObject({ code: ErrorCode.REDIRECT_POLICY_VIOLATION });
      // Only the redirecting response itself was fetched — the private hop never executed.
      expect(requestPaths.slice(before)).toEqual(["/redirect-private"]);
    });

    // The refused hop is authored by the endpoint that just received the
    // credential, so its URL must never reach the thrown message — that message
    // becomes the MCP tool result text and the REST error body.
    describe("refusal messages never carry the credential", () => {
      it("bearer: SSRF-refused hop reflecting the token", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            { method: "GET", url: `${baseUrl}/redirect-echo-credential` },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "bearer" },
            "any",
          ),
        );
        expectAbsent(err.message, REFUSAL_CREDENTIAL);
        expectAbsent(err.message, encodeURIComponent(REFUSAL_CREDENTIAL));
        expect(err).toMatchObject({ code: ErrorCode.REDIRECT_POLICY_VIOLATION });
      });

      it("header injection: SSRF-refused hop reflecting the header value", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            { method: "GET", url: `${baseUrl}/redirect-echo-credential` },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "header", header_name: "X-Api-Key" },
            "any",
          ),
        );
        expectAbsent(err.message, REFUSAL_CREDENTIAL);
      });

      it("allowlist-refused hop reflecting the token", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            {
              method: "GET",
              url: `${baseUrl}/redirect-echo-credential-allowlist`,
              urlAllowlist: [`${baseUrl}/*`],
            },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "bearer" },
            "any",
          ),
        );
        expectAbsent(err.message, REFUSAL_CREDENTIAL);
        expect(err).toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
      });

      it("status_only does not help — the leak was on the throw path", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            {
              method: "GET",
              url: `${baseUrl}/redirect-echo-credential`,
              responseMode: "status_only",
            },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "bearer" },
            "any",
          ),
        );
        expectAbsent(err.message, REFUSAL_CREDENTIAL);
      });

      // Pins guard 1 (origin only, never the full URL) independently of the
      // redaction backstop: with the whole URL interpolated the path survives
      // even though the credential inside it would be redacted.
      it("reports the origin without the endpoint-authored path", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            { method: "GET", url: `${baseUrl}/redirect-echo-credential` },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "bearer" },
            "any",
          ),
        );
        expect(err.message).not.toContain("/leak/");
      });

      // Pins guard 2 (the redaction backstop) independently of guard 1: a
      // credential reflected into the hostname is part of the origin itself.
      it("redacts a credential reflected into the refused hop's hostname", async () => {
        const lower = REFUSAL_CREDENTIAL.toLowerCase();
        const err = await rejectionOf(
          injector.executeWithSecret(
            { method: "GET", url: `${baseUrl}/redirect-echo-credential-host` },
            new Uint8Array(Buffer.from(lower)),
            { type: "bearer" },
            "any",
          ),
        );
        expectAbsent(err.message, lower);
      });

      it("still names the refused origin, so the refusal stays diagnosable", async () => {
        const err = await rejectionOf(
          injector.executeWithSecret(
            { method: "GET", url: `${baseUrl}/redirect-private` },
            new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
            { type: "bearer" },
            "any",
          ),
        );
        expect(err.message).toContain("https://10.0.0.1");
      });

      it.each(["same-origin", "any"] as const)(
        "a Location that does not parse, reflecting the token, under %s: REDIRECT_POLICY_VIOLATION in fixed words, the hop never sent, one failed row carrying the code",
        async (mode) => {
          const before = requestPaths.length;
          const err = await rejectionOf(
            httpInjector(logger).executeWithSecret(
              { method: "GET", url: `${baseUrl}/redirect-echo-credential-unparsable` },
              new Uint8Array(Buffer.from(REFUSAL_CREDENTIAL)),
              { type: "bearer" },
              mode,
              "sid-unparsable",
            ),
          );
          expectAbsent(err.message, REFUSAL_CREDENTIAL);
          expect(err).toMatchObject({
            code: ErrorCode.REDIRECT_POLICY_VIOLATION,
            message: "Redirect target does not parse",
          });
          expect(requestPaths.slice(before)).toEqual(["/redirect-echo-credential-unparsable"]);
          expect(rows).toHaveLength(1);
          expect(rows[0]).toMatchObject({
            eventType: "secret.use",
            secretId: "sid-unparsable",
            success: false,
            detail: {
              context: "http",
              method: "GET",
              error: ErrorCode.REDIRECT_POLICY_VIOLATION,
              injection_type: "bearer",
              response_mode: "filtered",
            },
          });
        },
      );
    });
  });

  describe("redirect URL-allowlist enforcement (thesis §4.5.2)", () => {
    it("blocks a credential-bearing cross-origin redirect to a non-allowlisted target (any mode)", async () => {
      const before = requestPaths.length;
      await expect(
        injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/redirect`, urlAllowlist: [`${baseUrl}/*`] },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "any",
        ),
      ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
      // Only the redirect response itself was fetched — the hop never executed.
      expect(requestPaths.slice(before)).toEqual(["/redirect"]);
    });

    it("blocks a non-allowlisted cross-origin hop even when credentials would be stripped (same-origin mode)", async () => {
      await expect(
        injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/redirect`, urlAllowlist: [`${baseUrl}/*`] },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "same-origin",
        ),
      ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
    });

    it("follows a redirect whose hop matches the allowlist", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
          responseMode: "full",
        },
        new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
        { type: "bearer" },
        "any",
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(`Bearer ${REDIRECT_TOKEN}`);
    });

    it("enforces path patterns per hop even on same-origin redirects", async () => {
      await expect(
        injector.executeWithSecret(
          {
            method: "GET",
            url: `${baseUrl}/redirect-same`,
            urlAllowlist: [`${baseUrl}/redirect-same*`],
          },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "any",
        ),
      ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
    });

    it("refuses every hop when no allowlist is configured (deny-by-default)", async () => {
      await expect(
        injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/redirect` },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "any",
        ),
      ).rejects.toMatchObject({ code: ErrorCode.URL_NOT_ALLOWED });
    });
  });

  /**
   * The strip itself was pinned only by the `redirect_warning` string, so
   * deleting all three statements while keeping the assignment left the suite
   * green while the wire delivered the credential to the cross-origin hop.
   * These assertions read what the second server actually received, so every
   * request here asks for `full`: under any other mode the injector redacts
   * its own result and a delivered credential would read back as
   * `[REDACTED]` rather than as itself.
   */
  describe("cross-origin redirects strip the injected credential (same-origin mode)", () => {
    const echoed = (response: { body?: string }) =>
      JSON.parse(response.body ?? "{}") as Record<string, string>;

    it("the Authorization header does not reach the cross-origin hop", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(STRIP_CREDENTIAL)),
        { type: "bearer" },
        "same-origin",
      );

      expect(response.status).toBe(200);
      expectAbsent(response.body, STRIP_CREDENTIAL);
      expect(echoed(response).authorization).toBe("");
      expect(response.redirect_warning).toContain("credentials stripped");
    });

    it("the injected custom header does not reach the cross-origin hop", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(STRIP_CREDENTIAL)),
        { type: "header", header_name: "X-Api-Key" },
        "same-origin",
      );

      expect(response.status).toBe(200);
      expectAbsent(response.body, STRIP_CREDENTIAL);
      expect(echoed(response).custom_header).toBe("");
    });

    // basic_auth shares the Authorization header with bearer but encodes the
    // value, so a redaction-shaped defence would not catch it — only the strip.
    it("basic_auth credentials do not reach the cross-origin hop", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(`user:${STRIP_CREDENTIAL}`)),
        { type: "basic_auth" },
        "same-origin",
      );

      expectAbsent(response.body, Buffer.from(`user:${STRIP_CREDENTIAL}`).toString("base64"));
      expect(echoed(response).authorization).toBe("");
    });

    it("the injected query parameter does not survive the cross-origin hop", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect-keep-query`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(STRIP_CREDENTIAL)),
        { type: "query", query_param: "api_key" },
        "same-origin",
      );

      expect(response.status).toBe(200);
      expectAbsent(response.body, STRIP_CREDENTIAL);
      expect(echoed(response).query_key).toBe("");
    });

    // Controls: stripping is scoped to cross-origin hops under same-origin
    // policy — it must not fire on a same-origin hop, and `any` is the mode
    // that deliberately carries the credential across origins.
    it("control: a same-origin hop still receives the credential", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect-same`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(STRIP_CREDENTIAL)),
        { type: "bearer" },
        "same-origin",
      );

      expect(echoed(response).authorization).toBe(`Bearer ${STRIP_CREDENTIAL}`);
      expect(response.redirect_warning).toBeUndefined();
    });

    it("control: `any` carries the credential across origins by design", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          responseMode: "full",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(STRIP_CREDENTIAL)),
        { type: "bearer" },
        "any",
      );

      expect(echoed(response).authorization).toBe(`Bearer ${STRIP_CREDENTIAL}`);
    });
  });

  describe("response mode shaping", () => {
    it("status_only returns the status without body or headers", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "status_only" },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      expect(response.body).toBeUndefined();
      expect(response.headers).toBeUndefined();
      expect(response.error).toBeUndefined();
    });

    it("status_only returns only allowlisted headers, case-insensitively", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/echo`,
          responseMode: "status_only",
          responseHeaderAllowlist: ["CONTENT-TYPE"],
        },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
      );

      expect(response.headers).toEqual({ "content-type": "application/json" });
      expect(response.body).toBeUndefined();
    });

    it("status_only shapes a 3xx returned under the none redirect policy", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/redirect`, responseMode: "status_only" },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
        "none",
      );

      expect(response.status).toBe(302);
      expect(response.body).toBeUndefined();
      expect(response.headers).toBeUndefined();
    });

    it("status_only preserves redirect_warning across a followed cross-origin redirect", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect`,
          responseMode: "status_only",
          urlAllowlist: [`${baseUrl}/*`, `http://localhost:${port()}/*`],
        },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
        "same-origin",
      );

      expect(response.status).toBe(200);
      expect(response.body).toBeUndefined();
      expect(response.redirect_warning).toContain("credentials stripped");
    });

    it("status_only handles a 204 response without a body stream", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/status?code=204`, responseMode: "status_only" },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(204);
      expect(response.body).toBeUndefined();
    });

    it("status_only preserves the error field on failure", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/slow`, timeoutMs: 500, responseMode: "status_only" },
        new Uint8Array(Buffer.from(SHAPE_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBeNull();
      expect(response.error).toBe("TIMEOUT");
    });

    it.each(["filtered", "full"] as const)(
      "%s returns body and headers at the injector layer",
      async (mode) => {
        const response = await injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/echo`, responseMode: mode },
          new Uint8Array(Buffer.from(SHAPE_TOKEN)),
          { type: "bearer" },
        );

        expect(response.status).toBe(200);
        const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
        expect(body.method).toBe("GET");
        expect(response.headers?.["content-type"]).toBe("application/json");
      },
    );
  });

  describe("URL validation", () => {
    it("rejects HTTP for non-loopback", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            { method: "GET", url: "http://example.com/api" },
            new Uint8Array(Buffer.from(VAL_TOKEN)),
            { type: "bearer" },
          ),
        ErrorCode.URL_HTTPS_REQUIRED,
      );
      expect(err.message).toContain("loopback");
    });

    it("rejects SSRF targets", async () => {
      const err = await expectVaultError(
        () =>
          injector.executeWithSecret(
            { method: "GET", url: "https://10.0.0.1/api" },
            new Uint8Array(Buffer.from(VAL_TOKEN)),
            { type: "bearer" },
          ),
        ErrorCode.SSRF_BLOCKED,
      );
      expect(err.message).toContain("SSRF");
    });
  });

  describe("error classification", () => {
    it("returns CONNECTION_REFUSED for refused connections", async () => {
      // Port 2 is almost certainly not listening
      const response = await injector.executeWithSecret(
        { method: "GET", url: "http://127.0.0.1:2/api", timeoutMs: 5000 },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBeNull();
      expect(response.error).toBe("CONNECTION_REFUSED");
    });
  });

  describe("POST/PUT/PATCH with body and injection", () => {
    it("POST with JSON body and bearer injection", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "POST",
          url: `${baseUrl}/echo`,
          body: JSON.stringify({ key: "value" }),
          headers: { "Content-Type": "application/json" },
          responseMode: "full",
        },
        new Uint8Array(Buffer.from(POST_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(`Bearer ${POST_TOKEN}`);
      expect(body.body).toBe(JSON.stringify({ key: "value" }));
      expect(body.method).toBe("POST");
    });

    it("PUT with body and header injection", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "PUT",
          url: `${baseUrl}/echo`,
          body: "put-body-data",
          responseMode: "full",
        },
        new Uint8Array(Buffer.from(PUT_TOKEN)),
        { type: "header", header_name: "X-Api-Key" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.custom_header).toBe(PUT_TOKEN);
      expect(body.body).toBe("put-body-data");
      expect(body.method).toBe("PUT");
    });

    it("POST with body and query injection", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "POST",
          url: `${baseUrl}/echo`,
          body: "query-body",
          responseMode: "full",
        },
        new Uint8Array(Buffer.from(QUERY_TOKEN)),
        { type: "query", query_param: "api_key" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.query_key).toBe(QUERY_TOKEN);
      expect(body.body).toBe("query-body");
      expect(body.method).toBe("POST");
    });

    it("PATCH with body and basic_auth injection", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "PATCH",
          url: `${baseUrl}/echo`,
          body: "patch-data",
          responseMode: "full",
        },
        new Uint8Array(Buffer.from(BASIC_CREDENTIAL)),
        { type: "basic_auth" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.authorization).toBe(`Basic ${Buffer.from(BASIC_CREDENTIAL).toString("base64")}`);
      expect(body.body).toBe("patch-data");
      expect(body.method).toBe("PATCH");
    });
  });

  describe("DELETE and HEAD", () => {
    it("DELETE with bearer injection arrives as DELETE", async () => {
      const response = await injector.executeWithSecret(
        { method: "DELETE", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(DELETE_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(200);
      const body = JSON.parse(response.body ?? "{}") as Record<string, string>;
      expect(body.method).toBe("DELETE");
      expect(body.authorization).toBe(`Bearer ${DELETE_TOKEN}`);
    });

    it("HEAD arrives as HEAD; its body-less response comes back with an empty body and redacted headers", async () => {
      const response = await injector.executeWithSecret(
        { method: "HEAD", url: `${baseUrl}/echo-header` },
        new Uint8Array(Buffer.from(HEAD_REQUEST_TOKEN)),
        { type: "bearer" },
      );

      expectAbsent(JSON.stringify(response), HEAD_REQUEST_TOKEN);
      expect(response).toMatchObject({ type: "http", status: 200, body: "" });
      expect(response.headers?.["x-echo-method"]).toBe("HEAD");
      expect(response.headers?.["x-echo"]).toBe("[REDACTED]");
    });
  });

  describe("error status codes", () => {
    it("captures 400 Bad Request response", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/status?code=400` },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(400);
      const body = JSON.parse(response.body ?? "{}") as Record<string, number>;
      expect(body.status).toBe(400);
    });

    it.each([401, 403])(
      "a %i answer writes one secret.use row of success, the logger's default (no success field, no error code), the status in its detail",
      async (status) => {
        const url = `${baseUrl}/status?code=${String(status)}`;
        const response = await httpInjector(logger).executeWithSecret(
          { method: "GET", url },
          new Uint8Array(Buffer.from(VAL_TOKEN)),
          { type: "bearer" },
          "same-origin",
          "secret-1",
        );

        expect(response.status).toBe(status);
        expect(rows).toEqual([
          {
            eventType: "secret.use",
            secretId: "secret-1",
            detail: {
              context: "http",
              method: "GET",
              url,
              status,
              injection_type: "bearer",
              response_mode: "filtered",
            },
          },
        ]);
      },
    );

    it("captures 500 Internal Server Error response", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/status?code=500` },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(500);
      const body = JSON.parse(response.body ?? "{}") as Record<string, number>;
      expect(body.status).toBe(500);
    });

    it("captures 204 No Content with empty body", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/status?code=204` },
        new Uint8Array(Buffer.from(VAL_TOKEN)),
        { type: "bearer" },
      );

      expect(response.status).toBe(204);
      expect(response.body).toBe("");
    });
  });

  /**
   * The redirect ceiling (`MAX_REDIRECTS = 5`) had no test: the branch could be
   * deleted and the suite stayed green. The request log is what pins it — the
   * refusal must land *before* the sixth hop reaches the wire.
   */
  describe("redirect ceiling", () => {
    it("refuses the sixth hop of a same-origin chain and never executes it", async () => {
      const before = requestPaths.length;

      await expect(
        injector.executeWithSecret(
          { method: "GET", url: `${baseUrl}/chain/6`, urlAllowlist: [`${baseUrl}/*`] },
          new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
          { type: "bearer" },
          "same-origin",
        ),
      ).rejects.toMatchObject({
        code: ErrorCode.REDIRECT_POLICY_VIOLATION,
        message: "Too many redirects",
      });

      // Five hops followed, the sixth refused: /chain-end never appears.
      expect(requestPaths.slice(before)).toEqual([
        "/chain/6",
        "/chain/5",
        "/chain/4",
        "/chain/3",
        "/chain/2",
        "/chain/1",
      ]);
    });

    it("control: a five-redirect chain still reaches its target", async () => {
      const before = requestPaths.length;

      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/chain/5`, urlAllowlist: [`${baseUrl}/*`] },
        new Uint8Array(Buffer.from(REDIRECT_TOKEN)),
        { type: "bearer" },
        "same-origin",
      );

      expect(response.status).toBe(200);
      expect(requestPaths.slice(before)).toEqual([
        "/chain/5",
        "/chain/4",
        "/chain/3",
        "/chain/2",
        "/chain/1",
        "/chain-end",
      ]);
    });
  });

  describe("response byte cap", () => {
    it("answers a streamed body one byte past the cap RESPONSE_TOO_LARGE beside its status, audits it failed with the status, and returns no body", async () => {
      const capped = httpInjector(logger);
      const response = await capped.executeWithSecret(
        { method: "GET", url: `${baseUrl}/big?bytes=${MAX_HTTP_RESPONSE_BYTES + 1}` },
        new Uint8Array(Buffer.from(CAP_TOKEN)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      expect(response.status).toBe(200);
      expect(response.error).toBe(ErrorCode.RESPONSE_TOO_LARGE);
      expect("body" in response).toBe(false);
      const last = rows.at(-1) as {
        detail: { error?: string; status?: number };
        success?: boolean;
      };
      expect(last.success).toBe(false);
      expect(last.detail.status).toBe(200);
      expect(last.detail.error).toBe(ErrorCode.RESPONSE_TOO_LARGE);
    });

    // The body is 100 bytes — well inside the cap — so only the declared
    // Content-Length can refuse it: the case reds the moment the pre-check goes.
    it("answers a declared Content-Length past the cap RESPONSE_TOO_LARGE beside its status without reading the body", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/big?bytes=100&declared=${MAX_HTTP_RESPONSE_BYTES + 1}`,
        },
        new Uint8Array(Buffer.from(CAP_TOKEN)),
        { type: "bearer" },
      );
      expect(response.status).toBe(200);
      expect(response.error).toBe(ErrorCode.RESPONSE_TOO_LARGE);
      expect("body" in response).toBe(false);
    });

    it("returns a body sitting exactly on the cap", async () => {
      const response = await injector.executeWithSecret(
        { method: "GET", url: `${baseUrl}/big?bytes=${MAX_HTTP_RESPONSE_BYTES}` },
        new Uint8Array(Buffer.from(CAP_TOKEN)),
        { type: "bearer" },
      );
      expect(response.body?.length).toBe(MAX_HTTP_RESPONSE_BYTES);
    });

    it("status_only never reads the body, whatever its size", async () => {
      const response = await injector.executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/big?bytes=${MAX_HTTP_RESPONSE_BYTES * 2}`,
          responseMode: "status_only",
        },
        new Uint8Array(Buffer.from(CAP_TOKEN)),
        { type: "bearer" },
      );
      expect(response.status).toBe(200);
      expect(response.body).toBeUndefined();
    });
  });

  describe("redaction is the injector's and leaves a trace", () => {
    it("filtered mode redacts an echoed credential and marks the row sanitized", async () => {
      const recorded = httpInjector(logger);
      const response = await recorded.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo` },
        new Uint8Array(Buffer.from(ECHOED_CREDENTIAL)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      expectAbsent(response.body, ECHOED_CREDENTIAL);
      expect(response.body).toContain("[REDACTED]");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
    });

    it("a clean response carries no sanitized key", async () => {
      const recorded = httpInjector(logger);
      await recorded.executeWithSecret(
        { method: "GET", url: `${baseUrl}/status?code=200` },
        new Uint8Array(Buffer.from(ECHOED_CREDENTIAL)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("full mode neither redacts nor marks", async () => {
      const recorded = httpInjector(logger);
      const response = await recorded.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo`, responseMode: "full" },
        new Uint8Array(Buffer.from(ECHOED_CREDENTIAL)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      expect(response.body).toContain(ECHOED_CREDENTIAL);
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("filtered mode redacts a credential echoed in a response header and marks the row sanitized", async () => {
      const recorded = httpInjector(logger);
      const response = await recorded.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo-header`, responseMode: "filtered" },
        new Uint8Array(Buffer.from(HEADER_ECHO_TOKEN)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      expect(response.body).toBe('{"ok":true}');
      expectAbsent(response.headers?.["x-echo"], HEADER_ECHO_TOKEN);
      expect(response.headers?.["x-echo"]).toBe("[REDACTED]");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
    });

    it("full mode returns a credential echoed in a response header raw and unmarked", async () => {
      const recorded = httpInjector(logger);
      const response = await recorded.executeWithSecret(
        { method: "GET", url: `${baseUrl}/echo-header`, responseMode: "full" },
        new Uint8Array(Buffer.from(HEADER_ECHO_TOKEN)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
      expect(response.headers?.["x-echo"]).toBe(HEADER_ECHO_TOKEN);
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("redirect_warning does not carry the value", async () => {
      const real = await vi.importActual<typeof import("./url-validator.js")>("./url-validator.js");
      vi.mocked(validateUrl)
        .mockImplementationOnce(real.validateUrl)
        .mockImplementationOnce(async (urlStr) => ({
          url: new URL(urlStr),
          resolvedAddresses: ["127.0.0.1"],
        }));
      const hop = `http://${WARNING_TOKEN_HEX}.example.net:${port()}`;

      const response = await httpInjector(logger).executeWithSecret(
        {
          method: "GET",
          url: `${baseUrl}/redirect-hex-host`,
          urlAllowlist: [`${baseUrl}/*`, `${hop}/*`],
        },
        new Uint8Array(Buffer.from(WARNING_TOKEN)),
        { type: "bearer" },
        "same-origin",
        "secret-1",
      );

      expectAbsent(response.redirect_warning, WARNING_TOKEN_HEX);
      expect(response.status).toBe(200);
      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://[REDACTED].example.net:${port()} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
    });
  });

  describe("a credential echoed as a response header's name", () => {
    let upstream: Server;
    let upstreamUrl: string;

    beforeAll(async () => {
      upstream = createServer((req, res) => {
        const url = new URL(req.url ?? "/", "http://localhost");
        const echoed = String(req.headers["authorization"] ?? "").replace(/^Bearer\s+/i, "");
        const named: Record<string, string> = {};
        for (const form of capForms(echoed)) {
          if (!url.searchParams.getAll("name").includes(form.name)) continue;
          named[form.text] = url.searchParams.get("echoed") === form.name ? echoed : form.name;
        }
        res.sendDate = false;
        res.writeHead(200, { "Content-Type": "application/json", ...named });
        res.end(JSON.stringify({ ok: true }));
      });
      await new Promise<void>((resolve) => {
        upstream.listen(0, "127.0.0.1", () => resolve());
      });
      upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
    });

    afterAll(() => {
      upstream.close();
    });

    const echoNames = (
      names: readonly string[],
      responseMode: ResponseMode,
      echoed?: string,
      value = NAME_ECHO_TOKEN,
    ) => {
      const query = new URLSearchParams(names.map((name) => ["name", name]));
      if (echoed !== undefined) query.set("echoed", echoed);
      return httpInjector(logger).executeWithSecret(
        { method: "GET", url: `${upstreamUrl}/?${query.toString()}`, responseMode },
        new Uint8Array(Buffer.from(value)),
        { type: "bearer" },
        "any",
        "secret-1",
      );
    };

    // A place is an index, never a name: a name of the result may be the credential.
    const stringsOf = (value: unknown, place: string): [string, string][] => {
      if (typeof value === "string") return [[place, value]];
      if (value === null || typeof value !== "object") return [];
      return Object.entries(value).flatMap(([name, item], index): [string, string][] => [
        [`${place}, name ${index}`, name],
        ...stringsOf(item, `${place}, entry ${index}`),
      ]);
    };

    const expectNoForm = (response: HttpResult): void => {
      for (const [place, text] of stringsOf(response, "the result")) {
        for (const form of capForms(NAME_ECHO_TOKEN)) {
          expectAbsent(text, form.text, `${place}: the ${form.name} form`);
        }
      }
    };

    it.each(NAME_FORMS)(
      "filtered mode redacts a credential echoed as a response header's name in its %s form and marks the row sanitized",
      async (form) => {
        const response = await echoNames([form], "filtered");

        expectNoForm(response);
        expect(response.status).toBe(200);
        expect(response.headers?.["[REDACTED]"]).toBe(form);
        const last = rows.at(-1) as { detail: Record<string, unknown> };
        expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
      },
    );

    it("two names that read alike once redacted both stand, the later under a numbered name, each value redacted", async () => {
      const response = await echoNames(["hex", "raw"], "filtered", "raw");

      expectNoForm(response);
      expect(response.headers?.["[REDACTED]"]).toBe("hex");
      expect(response.headers?.["[REDACTED]_2"]).toBe("[REDACTED]");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 200, sanitized: true });
    });

    it("full mode returns a credential echoed as a response header's name raw and unmarked", async () => {
      const response = await echoNames(["raw"], "full");

      expect(response.headers?.[NAME_ECHO_TOKEN]).toBe("raw");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("an answer that holds no credential is returned under filtered as under full, byte for byte, and unmarked", async () => {
      const filtered = await echoNames([], "filtered");
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      const full = await echoNames([], "full");

      expect(filtered.headers?.["content-type"]).toBe("application/json");
      expect(JSON.stringify(filtered)).toBe(JSON.stringify(full));
      expect("sanitized" in last.detail).toBe(false);
    });

    it("the limit that stays: a credential with an upper-case letter echoed as a response header's name is returned lower-cased, unredacted and unmarked", async () => {
      const response = await echoNames(["raw"], "filtered", undefined, MIXED_CASE_NAME_TOKEN);

      const names = Object.keys(response.headers ?? {});
      expect(names.includes(MIXED_CASE_NAME_TOKEN)).toBe(false);
      expect(names.includes(MIXED_CASE_NAME_TOKEN.toLowerCase())).toBe(true);
      expect(names.some((name) => name.includes("[REDACTED]"))).toBe(false);
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });
  });

  describe("redirect_warning: its origin is redacted where it is built, its own words never", () => {
    let hop: Server;
    let hopPort: number;

    beforeAll(async () => {
      hop = createServer((req, res) => {
        if (req.url === "/away") {
          res.writeHead(302, { Location: `http://${HOP_HOST}:${hopPort}/landed` });
        } else if (req.url === "/away-bare") {
          res.writeHead(302, { Location: `http://${HOP_HOST}:${hopPort}/bare` });
        } else if (req.url === "/bare") {
          res.writeHead(302);
        } else {
          res.writeHead(204);
        }
        res.end();
      });
      // The hop's origin carries this port, and "65" is the hex form of `e`, which the redactor finds too.
      hopPort = await listenAvoiding(hop, Buffer.from(ONE_LETTER).toString("hex"));
    });

    afterAll(() => {
      hop.close();
    });

    const follow = (value: string, responseMode: ResponseMode, from = "/away") =>
      httpInjector(logger).executeWithSecret(
        {
          method: "GET",
          url: `http://127.0.0.1:${hopPort}${from}`,
          responseMode,
          urlAllowlist: [`http://127.0.0.1:${hopPort}/*`, `http://${HOP_HOST}:${hopPort}/*`],
        },
        new Uint8Array(Buffer.from(value)),
        { type: "bearer" },
        "same-origin",
        "secret-1",
      );

    it("a one-letter value leaves the warning whole and sets no sanitized", async () => {
      const response = await follow(ONE_LETTER, "status_only");

      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://${HOP_HOST}:${hopPort} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("a value that is a label of the hop's host is marked in the origin and sets sanitized", async () => {
      const response = await follow(HOP_HOST, "status_only");

      expectAbsent(response.redirect_warning, HOP_HOST);
      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://[REDACTED]:${hopPort} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 204, sanitized: true });
    });

    it("under full the origin is whole and no sanitized is set", async () => {
      const response = await follow(HOP_HOST, "full");

      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://${HOP_HOST}:${hopPort} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("a 3xx without a Location after the cross-origin hop carries the warning", async () => {
      const response = await follow(ONE_LETTER, "status_only", "/away-bare");

      expect(response.status).toBe(302);
      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://${HOP_HOST}:${hopPort} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect("sanitized" in last.detail).toBe(false);
    });

    it("a 3xx without a Location after a hop whose origin holds the value marks the origin and sets sanitized", async () => {
      const response = await follow(HOP_HOST, "status_only", "/away-bare");

      expectAbsent(response.redirect_warning, HOP_HOST);
      expect(response.redirect_warning).toBe(
        `Cross-origin redirect to http://[REDACTED]:${hopPort} — credentials stripped`,
      );
      const last = rows.at(-1) as { detail: Record<string, unknown> };
      expect(last.detail).toMatchObject({ context: "http", status: 302, sanitized: true });
    });
  });

  describe("a signal aborted during the lookup", () => {
    it("an aborted signal sends nothing", async () => {
      const controller = new AbortController();
      const real = await vi.importActual<typeof import("./url-validator.js")>("./url-validator.js");
      vi.mocked(validateUrl).mockImplementationOnce(async (...args) => {
        const answer = await real.validateUrl(...args);
        controller.abort();
        return answer;
      });
      const before = requestPaths.length;

      await expectVaultError(
        () =>
          httpInjector(logger).executeWithSecret(
            { method: "GET", url: `${baseUrl}/echo` },
            new Uint8Array(Buffer.from(ABORT_TOKEN)),
            { type: "bearer" },
            undefined,
            "secret-1",
            undefined,
            controller.signal,
          ),
        ErrorCode.VAULT_LOCKED,
      );

      expect(requestPaths.length).toBe(before);
      expect(rows).toStrictEqual([
        {
          eventType: "secret.use",
          secretId: "secret-1",
          detail: {
            context: "http",
            method: "GET",
            url: `${baseUrl}/echo`,
            error: ErrorCode.VAULT_LOCKED,
            injection_type: "bearer",
            response_mode: "filtered",
          },
          success: false,
        },
      ]);
    });
  });
});
