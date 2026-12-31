import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { constants as http2Constants, createSecureServer } from "node:http2";
import type { ServerHttp2Stream } from "node:http2";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer } from "node:net";
import type { Server } from "node:net";
import { join } from "node:path";
import { getCACertificates, rootCertificates, setDefaultCACertificates } from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { vaultFetch } from "@harpoc/core";
import { ErrorCode, HARPOC_VERSION, VaultError } from "@harpoc/shared";
import { generateCertKeyPair } from "../key-pair.js";
import { jwkThumbprint, publicJwk } from "./jws.js";
import { AcmeClient, AcmeProblemError } from "./acme-client.js";
import type { AcmeAuthorization, AcmeClientOptions } from "./acme-client.js";
import {
  expectAbsent,
  expectVaultError,
  listenOnLoopback,
  longScalarKey,
  pqPeerOptions,
  startLateAlertServer,
  startPqHttpsServer,
} from "@harpoc/test-utils";
import { deadPort } from "@harpoc/test-utils/dead-port";

const delays = vi.hoisted(() => [] as number[]);
vi.mock("node:timers/promises", async (importOriginal) => ({
  ...(await importOriginal<typeof import("node:timers/promises")>()),
  setTimeout: async (ms?: number) => {
    delays.push(ms ?? 0);
  },
}));

const DIRECTORY_URL = "https://acme.example.com/directory";
const NEW_NONCE_URL = "https://acme.example.com/acme/new-nonce";
const NEW_ACCOUNT_URL = "https://acme.example.com/acme/new-acct";
const NEW_ORDER_URL = "https://acme.example.com/acme/new-order";
const ACCOUNT_URL = "https://acme.example.com/acme/acct/1";
const ORDER_URL = "https://acme.example.com/acme/order/1";
const AUTHZ_URL = "https://acme.example.com/acme/authz/1";
const HTTP01_URL = "https://acme.example.com/acme/chall/1";
const DNS01_URL = "https://acme.example.com/acme/chall/2";
const PERSIST_URL = "https://acme.example.com/acme/chall/3";
const FINALIZE_URL = "https://acme.example.com/acme/order/1/finalize";
const CERTIFICATE_URL = "https://acme.example.com/acme/cert/1";

const DIRECTORY_BODY = {
  newNonce: NEW_NONCE_URL,
  newAccount: NEW_ACCOUNT_URL,
  newOrder: NEW_ORDER_URL,
  revokeCert: "https://acme.example.com/acme/revoke-cert",
  keyChange: "https://acme.example.com/acme/key-change",
};

const PEM_CHAIN =
  "-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n" +
  "-----BEGIN CERTIFICATE-----\naXNzdWVy\n-----END CERTIFICATE-----\n";

const BAD_NONCE_TYPE = "urn:ietf:params:acme:error:badNonce";

const MARKER = "zq-foreign-text-marker";
const LONG_PROBLEM_TYPE = `${MARKER} ${"A".repeat(200 - MARKER.length - 1)}`;
const UNLISTED_PROBLEM_TYPES = [
  { what: "the marker", type: MARKER },
  { what: "200 printable characters", type: LONG_PROBLEM_TYPE },
];
const MARKER_CERTIFICATE_URL = `https://${MARKER}.example/acme/cert/1`;
const OPERATOR_DIRECTORY_URL = "https://acme.operator.example/directory";

const accountKeyPem = generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" }).privateKeyPem;
const accountJwk = publicJwk(accountKeyPem);

const acmeFailed = expect.objectContaining({ code: ErrorCode.CERT_ACME_FAILED });

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
  redirect: RequestInit["redirect"];
}

const headerRecord = (init: RequestInit["headers"]): Record<string, string> => {
  const record: Record<string, string> = {};
  new Headers(init).forEach((value, key) => {
    record[key] = value;
  });
  return record;
};

class FakeCa {
  readonly calls: Call[] = [];
  private readonly queue: Response[] = [];

  readonly fetch: typeof fetch = (input, init) => {
    const next = this.queue.shift();
    this.calls.push({
      url: String(input),
      method: init?.method ?? "GET",
      headers: headerRecord(init?.headers),
      body: typeof init?.body === "string" ? init.body : "",
      redirect: init?.redirect,
    });
    if (next === undefined) {
      return Promise.reject(new Error(`unexpected request to ${String(input)}`));
    }
    return Promise.resolve(next);
  };

  enqueue(...responses: Response[]): this {
    this.queue.push(...responses);
    return this;
  }

  posts(): Call[] {
    return this.calls.filter((call) => call.method === "POST");
  }

  heads(): Call[] {
    return this.calls.filter((call) => call.method === "HEAD");
  }
}

const json = (
  body: unknown,
  init: { status?: number; headers?: Record<string, string> } = {},
): Response =>
  new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers: { "content-type": "application/json", ...init.headers },
  });

const nonce = (value: string): Response =>
  new Response(null, { status: 200, headers: { "replay-nonce": value } });

const problem = (
  status: number,
  type: string,
  detail: string,
  headers: Record<string, string> = {},
): Response =>
  json(
    { type, status, detail },
    { status, headers: { "content-type": "application/problem+json", ...headers } },
  );

const badNonce = (fresh: string): Response =>
  problem(400, BAD_NONCE_TYPE, "JWS has an invalid anti-replay nonce: STALE", {
    "replay-nonce": fresh,
  });

const authorizationBody = (): unknown => ({
  identifier: { type: "dns", value: "a.example.com" },
  status: "pending",
  challenges: [
    { type: "http-01", url: HTTP01_URL, token: "tok-http", status: "pending" },
    { type: "dns-01", url: DNS01_URL, token: "tok-dns", status: "pending" },
  ],
});

/** A CA whose directory has already been served — the queue starts at newNonce. */
const caWith = (...responses: Response[]): FakeCa =>
  new FakeCa().enqueue(json(DIRECTORY_BODY), ...responses);

const jwsOf = (call: Call): { protected: string; payload: string; signature: string } =>
  JSON.parse(call.body) as { protected: string; payload: string; signature: string };

const headerOf = (call: Call): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwsOf(call).protected, "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;

const payloadOf = (call: Call): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwsOf(call).payload, "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;

const at = (calls: Call[], index: number): Call => {
  const call = calls[index];
  if (call === undefined) throw new Error(`no call at index ${index} (have ${calls.length})`);
  return call;
};

const messageOf = async (run: () => Promise<unknown>): Promise<string> =>
  (await expectVaultError(run, ErrorCode.CERT_ACME_FAILED)).message;

const makeClient = (ca: FakeCa, overrides: Partial<AcmeClientOptions> = {}): AcmeClient =>
  new AcmeClient({
    directoryUrl: DIRECTORY_URL,
    accountKeyPem,
    fetchImpl: ca.fetch,
    maxRetryAfterMs: 0,
    ...overrides,
  });

const registeredClient = (ca: FakeCa, overrides: Partial<AcmeClientOptions> = {}): AcmeClient => {
  const client = makeClient(ca, overrides);
  client.accountUrl = ACCOUNT_URL;
  return client;
};

describe("AcmeClient happy path", () => {
  const ca = new FakeCa();
  const csrDer = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 0xff, 0xfe, 0x00, 0x7f]);
  let calls: Call[];
  let order: { orderUrl: string; authorizationUrls: string[]; finalizeUrl: string };
  let authorization: AcmeAuthorization;
  let polled: { status: string; certificateUrl?: string };
  let chain: string;

  beforeAll(async () => {
    ca.enqueue(
      json(DIRECTORY_BODY),
      nonce("n1"),
      json(
        { status: "valid", contact: ["mailto:ops@example.com"] },
        { status: 201, headers: { location: ACCOUNT_URL, "replay-nonce": "n2" } },
      ),
      json(
        { status: "pending", authorizations: [AUTHZ_URL], finalize: FINALIZE_URL },
        { status: 201, headers: { location: ORDER_URL, "replay-nonce": "n3" } },
      ),
      json(authorizationBody(), { headers: { "replay-nonce": "n4" } }),
      json(
        { type: "http-01", url: HTTP01_URL, token: "tok-http", status: "pending" },
        { headers: { "replay-nonce": "n5" } },
      ),
      json(
        { type: "http-01", url: HTTP01_URL, token: "tok-http", status: "valid" },
        { headers: { "replay-nonce": "n6" } },
      ),
      json({ status: "processing" }, { headers: { "replay-nonce": "n7" } }),
      json(
        { status: "valid", certificate: CERTIFICATE_URL },
        { headers: { "replay-nonce": "n8" } },
      ),
      new Response(PEM_CHAIN, {
        status: 200,
        headers: { "content-type": "application/pem-certificate-chain", "replay-nonce": "n9" },
      }),
    );

    const client = makeClient(ca);
    expect(await client.ensureAccount("ops@example.com")).toBe(ACCOUNT_URL);
    order = await client.newOrder(["a.example.com"]);
    const authzUrl = order.authorizationUrls[0];
    if (authzUrl === undefined) throw new Error("no authorization URL");
    authorization = await client.getAuthorization(authzUrl);
    const challenge = authorization.challenges.find((entry) => entry.type === "http-01");
    if (challenge === undefined) throw new Error("no http-01 challenge");
    await client.respondChallenge(challenge.url);
    await client.finalize(order.finalizeUrl, csrDer);
    polled = await client.pollOrder(order.orderUrl);
    chain = await client.downloadCertificate(polled.certificateUrl ?? "");
    calls = ca.calls;
  });

  it("issues exactly the ten requests the flow needs, in order", () => {
    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual([
      `GET ${DIRECTORY_URL}`,
      `HEAD ${NEW_NONCE_URL}`,
      `POST ${NEW_ACCOUNT_URL}`,
      `POST ${NEW_ORDER_URL}`,
      `POST ${AUTHZ_URL}`,
      `POST ${HTTP01_URL}`,
      `POST ${HTTP01_URL}`,
      `POST ${FINALIZE_URL}`,
      `POST ${ORDER_URL}`,
      `POST ${CERTIFICATE_URL}`,
    ]);
  });

  it("fetches the directory once, with a bodyless GET, and newNonce once", () => {
    expect(calls.filter((call) => call.url === DIRECTORY_URL)).toHaveLength(1);
    expect(calls.filter((call) => call.url === NEW_NONCE_URL)).toHaveLength(1);
    expect(at(calls, 0).body).toBe("");
  });

  it("each request, the bodyless ones too, names Harpoc and its version, and no HTTP client where the fetch is an embedder's", () => {
    expect(calls.map((call) => [call.method, call.headers["user-agent"]])).toEqual(
      ["GET", "HEAD", ...Array.from({ length: 8 }, () => "POST")].map((method) => [
        method,
        `harpoc/${HARPOC_VERSION}`,
      ]),
    );
  });

  it("chains every Replay-Nonce from the previous response into the next POST", () => {
    expect(ca.posts().map((call) => headerOf(call)["nonce"])).toEqual([
      "n1",
      "n2",
      "n3",
      "n4",
      "n5",
      "n6",
      "n7",
      "n8",
    ]);
  });

  it("signs newAccount with a jwk header and the terms-of-service payload", () => {
    const call = at(calls, 2);
    expect(call.headers["content-type"]).toBe("application/jose+json");
    expect(headerOf(call)).toEqual({
      alg: "ES256",
      jwk: accountJwk,
      nonce: "n1",
      url: NEW_ACCOUNT_URL,
    });
    expect(payloadOf(call)).toEqual({
      termsOfServiceAgreed: true,
      contact: ["mailto:ops@example.com"],
    });
  });

  it("switches to a kid header once the account exists", () => {
    for (const index of [3, 4, 5, 6, 7, 8, 9]) {
      const header = headerOf(at(calls, index));
      expect(header["kid"]).toBe(ACCOUNT_URL);
      expect(header["jwk"]).toBeUndefined();
      expect(header["alg"]).toBe("ES256");
    }
  });

  it("binds every protected header to the URL the request is sent to", () => {
    for (const call of ca.posts()) {
      expect(headerOf(call)["url"]).toBe(call.url);
    }
  });

  it("orders the identifiers as dns entries and returns the order URLs", () => {
    expect(payloadOf(at(calls, 3))).toEqual({
      identifiers: [{ type: "dns", value: "a.example.com" }],
    });
    expect(order).toEqual({
      orderUrl: ORDER_URL,
      authorizationUrls: [AUTHZ_URL],
      finalizeUrl: FINALIZE_URL,
    });
  });

  it("reads the authorization with POST-as-GET and returns its domain, status and challenges", () => {
    expect(jwsOf(at(calls, 4)).payload).toBe("");
    expect(authorization).toEqual({
      domain: "a.example.com",
      status: "pending",
      challenges: [
        { type: "http-01", url: HTTP01_URL, token: "tok-http" },
        { type: "dns-01", url: DNS01_URL, token: "tok-dns" },
      ],
    });
  });

  it("responds to the challenge with an empty JSON object, then polls it", () => {
    expect(payloadOf(at(calls, 5))).toEqual({});
    expect(jwsOf(at(calls, 6)).payload).toBe("");
  });

  it("finalizes with the base64url of the DER CSR and nothing else", () => {
    const payload = payloadOf(at(calls, 7));
    expect(Object.keys(payload)).toEqual(["csr"]);
    expect(payload["csr"]).toBe("MIIBCv_-AH8");
    expect(payload["csr"]).toBe(Buffer.from(csrDer).toString("base64url"));
  });

  it("polls the order and downloads the PEM chain with POST-as-GET", () => {
    expect(polled).toEqual({ status: "valid", certificateUrl: CERTIFICATE_URL });
    expect(jwsOf(at(calls, 9)).payload).toBe("");
    expect(at(calls, 9).headers["accept"]).toBe("application/pem-certificate-chain");
    expect(chain).toBe(PEM_CHAIN);
  });
});

describe("AcmeClient account handling", () => {
  it("treats an existing-account 200 with a Location header as success", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "valid" },
        { status: 200, headers: { location: ACCOUNT_URL, "replay-nonce": "n2" } },
      ),
    );
    const client = makeClient(ca);
    expect(await client.ensureAccount("ops@example.com")).toBe(ACCOUNT_URL);
    expect(client.accountUrl).toBe(ACCOUNT_URL);
  });

  /*
   * RFC 8555 §6.2: newAccount is one of the two requests that MUST be signed
   * with an embedded jwk, never a kid. A second ensureAccount must therefore
   * not re-POST it once an account URL is known — Boulder answers a kid-signed
   * newAccount with `malformed`.
   */
  it("is idempotent: a second ensureAccount issues no request at all", async () => {
    const ca = caWith(
      nonce("n1"),
      json({}, { status: 201, headers: { location: ACCOUNT_URL, "replay-nonce": "n2" } }),
    );
    const client = makeClient(ca);
    expect(await client.ensureAccount("ops@example.com")).toBe(ACCOUNT_URL);
    expect(await client.ensureAccount("ops@example.com")).toBe(ACCOUNT_URL);
    expect(await client.ensureAccount("someone-else@example.com")).toBe(ACCOUNT_URL);
    expect(ca.posts()).toHaveLength(1);
    expect(ca.calls).toHaveLength(3);
    const header = headerOf(at(ca.posts(), 0));
    expect(header["jwk"]).toEqual(accountJwk);
    expect(header["kid"]).toBeUndefined();
  });

  it("short-circuits ensureAccount for a restored account, touching no network", async () => {
    const ca = new FakeCa();
    const client = makeClient(ca);
    client.accountUrl = ACCOUNT_URL;
    expect(await client.ensureAccount("ops@example.com")).toBe(ACCOUNT_URL);
    expect(ca.calls).toHaveLength(0);
  });

  it("refuses a newAccount response without a Location header", async () => {
    const ca = caWith(
      nonce("n1"),
      json({ status: "valid" }, { status: 201, headers: { "replay-nonce": "n2" } }),
    );
    await expect(makeClient(ca).ensureAccount("ops@example.com")).rejects.toThrow(acmeFailed);
  });

  it("restores a stored account URL without re-registering", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "pending", authorizations: [AUTHZ_URL], finalize: FINALIZE_URL },
        { status: 201, headers: { location: ORDER_URL, "replay-nonce": "n2" } },
      ),
    );
    const client = makeClient(ca);
    expect(client.accountUrl).toBeNull();
    client.accountUrl = ACCOUNT_URL;
    await client.newOrder(["a.example.com"]);
    expect(ca.calls.some((call) => call.url === NEW_ACCOUNT_URL)).toBe(false);
    expect(headerOf(at(ca.posts(), 0))["kid"]).toBe(ACCOUNT_URL);
  });

  it("refuses to restore an account URL that fails ACME URL validation", () => {
    const client = makeClient(new FakeCa());
    expect(() => {
      client.accountUrl = "http://acme.example.com/acct/1";
    }).toThrow(acmeFailed);
    expect(client.accountUrl).toBeNull();
  });

  it("refuses every account-bound operation before an account exists", async () => {
    const ca = new FakeCa();
    const client = makeClient(ca);
    await expect(client.newOrder(["a.example.com"])).rejects.toThrow(acmeFailed);
    await expect(client.getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
    await expect(client.respondChallenge(HTTP01_URL)).rejects.toThrow(acmeFailed);
    await expect(client.pollOrder(ORDER_URL)).rejects.toThrow(acmeFailed);
    await expect(client.finalize(FINALIZE_URL, new Uint8Array([1]))).rejects.toThrow(acmeFailed);
    await expect(client.downloadCertificate(CERTIFICATE_URL)).rejects.toThrow(acmeFailed);
    client.accountUrl = ACCOUNT_URL;
    client.accountUrl = null;
    await expect(client.pollOrder(ORDER_URL)).rejects.toThrow(acmeFailed);
    expect(ca.calls).toHaveLength(0);
  });

  it("refuses an order with no domains before touching the network", async () => {
    const ca = new FakeCa();
    await expect(registeredClient(ca).newOrder([])).rejects.toThrow(acmeFailed);
    expect(ca.calls).toHaveLength(0);
  });

  it("refuses an order carrying a blank or whitespace-only domain", async () => {
    const ca = new FakeCa();
    const client = registeredClient(ca);
    await expect(client.newOrder([""])).rejects.toThrow(acmeFailed);
    await expect(client.newOrder(["a.example.com", "   "])).rejects.toThrow(acmeFailed);
    await expect(client.newOrder(["\t\n"])).rejects.toThrow(acmeFailed);
    expect(ca.calls).toHaveLength(0);
  });

  it("surfaces the authorization status so a valid authorization need not be solved again", async () => {
    for (const status of ["pending", "valid"]) {
      const ca = caWith(nonce("n1"), json({ ...(authorizationBody() as object), status }));
      const authorization = await registeredClient(ca).getAuthorization(AUTHZ_URL);
      expect(authorization.status).toBe(status);
      expect(authorization.domain).toBe("a.example.com");
    }
  });

  it("refuses an authorization that carries no status member", async () => {
    const ca = caWith(
      nonce("n1"),
      json({
        identifier: { type: "dns", value: "a.example.com" },
        challenges: [{ type: "http-01", url: HTTP01_URL, token: "tok-http" }],
      }),
    );
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toContain("status");
  });

  it.each([
    {
      what: "beside http-01",
      status: "pending",
      own: [{ type: "http-01", url: HTTP01_URL, token: "tok-http", status: "pending" }],
      read: [{ type: "http-01", url: HTTP01_URL, token: "tok-http" }],
    },
    { what: "alone in a valid one", status: "valid", own: [], read: [] },
  ])(
    "an authorization is read with a challenge that has no token: $what",
    async ({ status, own, read }) => {
      const persist = {
        type: "dns-persist-01",
        url: PERSIST_URL,
        status: "pending",
        accounturi: ACCOUNT_URL,
        "issuer-domain-names": ["ca.example"],
      };
      const ca = caWith(
        nonce("n1"),
        json({
          identifier: { type: "dns", value: "a.example.com" },
          status,
          challenges: [...own, persist],
        }),
      );

      const authorization = await registeredClient(ca).getAuthorization(AUTHZ_URL);

      expect(authorization).toStrictEqual({
        domain: "a.example.com",
        status,
        challenges: [...read, { type: "dns-persist-01", url: PERSIST_URL }],
      });
    },
  );

  it.each([
    { what: "the empty string", token: "" },
    { what: "a number", token: 7 },
    { what: "null", token: null },
    { what: "an array of one string", token: ["tok-http"] },
    { what: "an object", token: { value: "tok-http" } },
  ])("a token that is no non-empty string is left out: $what", async ({ token }) => {
    const ca = caWith(
      nonce("n1"),
      json({
        identifier: { type: "dns", value: "a.example.com" },
        status: "pending",
        challenges: [{ type: "http-01", url: HTTP01_URL, token, status: "pending" }],
      }),
    );

    const { challenges } = await registeredClient(ca).getAuthorization(AUTHZ_URL);

    expect(challenges).toStrictEqual([{ type: "http-01", url: HTTP01_URL }]);
  });
});

describe("AcmeClient key authorization and account key algorithm", () => {
  it("joins the token and the account key thumbprint with a dot", () => {
    const client = makeClient(new FakeCa());
    expect(client.keyAuthorization("tok-http")).toBe(`tok-http.${jwkThumbprint(accountJwk)}`);
    expect(client.keyAuthorization("tok-http")).toMatch(/^tok-http\.[A-Za-z0-9_-]{43}$/);
  });

  it("derives the protected-header alg from the account key, matching signJws", async () => {
    const keys: [string, string][] = [
      [generateCertKeyPair({ algorithm: "ec", namedCurve: "P-256" }).privateKeyPem, "ES256"],
      [generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }).privateKeyPem, "ES384"],
      [
        generateKeyPairSync("ec", {
          namedCurve: "P-521",
          privateKeyEncoding: { type: "pkcs8", format: "pem" },
          publicKeyEncoding: { type: "spki", format: "pem" },
        }).privateKey,
        "ES512",
      ],
      [generateCertKeyPair({ algorithm: "rsa" }).privateKeyPem, "RS256"],
      [generateCertKeyPair({ algorithm: "ml-dsa", parameterSet: 44 }).privateKeyPem, "ML-DSA-44"],
    ];
    for (const [privateKeyPem, alg] of keys) {
      const ca = caWith(
        nonce("n1"),
        json(authorizationBody(), { headers: { "replay-nonce": "n2" } }),
      );
      await registeredClient(ca, { accountKeyPem: privateKeyPem }).getAuthorization(AUTHZ_URL);
      expect(headerOf(at(ca.posts(), 0))["alg"]).toBe(alg);
    }
  });

  it("refuses an account key signJws could never sign with", async () => {
    const refusals = [
      ["secp256k1", "unsupported account key curve: secp256k1"],
      ["brainpoolP256r1", "unsupported EC curve: it has no JWK name"],
    ] as const;
    for (const [namedCurve, reason] of refusals) {
      const { privateKey } = generateKeyPairSync("ec", {
        namedCurve,
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
      });
      const err = await expectVaultError(
        () => new AcmeClient({ directoryUrl: DIRECTORY_URL, accountKeyPem: privateKey }),
        ErrorCode.CERT_ACME_FAILED,
      );
      expect(err.message).toBe(`ACME operation failed: ${reason}`);
      expect(err.cause).toBeUndefined();
    }
    expect(
      () => new AcmeClient({ directoryUrl: DIRECTORY_URL, accountKeyPem: "not a pem" }),
    ).toThrow(acmeFailed);
  });

  it("an account key whose scalar is longer than its curve makes no client, so no request", async () => {
    const err = await expectVaultError(
      () =>
        new AcmeClient({
          directoryUrl: DIRECTORY_URL,
          accountKeyPem: longScalarKey(accountKeyPem),
        }),
      ErrorCode.CERT_ACME_FAILED,
    );
    expect(err.message).toBe("ACME operation failed: private key PEM is not parseable");
  });

  it("carries no algorithm table of its own — the alg comes from jws.ts (tripwire)", () => {
    const source = readFileSync(new URL("./acme-client.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/"P-(256|384|521)"/);
    expect(source).not.toMatch(/"(RS256|ES(256|384|512))"/);
    expect(source).not.toContain('"ML-DSA');
    expect(source).toContain("jwsAlgOf(");
  });
});

describe("AcmeClient nonce handling", () => {
  it("fetches a fresh nonce with HEAD whenever the pool has run dry", async () => {
    const ca = caWith(
      nonce("m1"),
      json(authorizationBody()),
      nonce("m2"),
      json(authorizationBody()),
    );
    const client = registeredClient(ca);
    await client.getAuthorization(AUTHZ_URL);
    await client.getAuthorization(AUTHZ_URL);
    expect(ca.heads()).toHaveLength(2);
    expect(ca.heads().map((call) => call.url)).toEqual([NEW_NONCE_URL, NEW_NONCE_URL]);
    expect(ca.posts().map((call) => headerOf(call)["nonce"])).toEqual(["m1", "m2"]);
  });

  it("captures the nonce carried by an error response", async () => {
    const ca = caWith(
      nonce("m1"),
      problem(403, "urn:ietf:params:acme:error:unauthorized", "no", { "replay-nonce": "m2" }),
      json(authorizationBody()),
    );
    const client = registeredClient(ca);
    await expect(client.getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
    await client.getAuthorization(AUTHZ_URL);
    expect(ca.heads()).toHaveLength(1);
    expect(headerOf(at(ca.posts(), 1))["nonce"]).toBe("m2");
  });

  it("refuses when the newNonce endpoint supplies no Replay-Nonce header", async () => {
    const ca = caWith(new Response(null, { status: 200 }));
    await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
    expect(ca.posts()).toHaveLength(0);
  });
});

describe("AcmeClient badNonce retry", () => {
  it("replays the same request with the fresh nonce, in exactly two attempts", async () => {
    const ca = caWith(
      nonce("stale"),
      badNonce("fresh"),
      json(authorizationBody(), { headers: { "replay-nonce": "after" } }),
    );
    const authorization = await registeredClient(ca).getAuthorization(AUTHZ_URL);
    const posts = ca.posts();
    expect(posts).toHaveLength(2);
    expect(headerOf(at(posts, 0))["nonce"]).toBe("stale");
    expect(headerOf(at(posts, 1))["nonce"]).toBe("fresh");
    expect(at(posts, 0).url).toBe(at(posts, 1).url);
    expect(jwsOf(at(posts, 0)).payload).toBe(jwsOf(at(posts, 1)).payload);
    expect(ca.heads()).toHaveLength(1);
    expect(authorization.domain).toBe("a.example.com");
  });

  it("gives up after three attempts and reports the badNonce type", async () => {
    const ca = caWith(nonce("s1"), badNonce("f1"), badNonce("f2"), badNonce("f3"));
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toContain("badNonce");
    expect(ca.posts()).toHaveLength(3);
    expect(ca.posts().map((call) => headerOf(call)["nonce"])).toEqual(["s1", "f1", "f2"]);
  });

  it("throws a typed error, not a bare one, when the replays run out", async () => {
    const ca = caWith(nonce("s1"), badNonce("f1"), badNonce("f2"), badNonce("f3"));
    await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
  });
});

describe("AcmeClient problem documents", () => {
  const unauthorized = (): Response =>
    problem(
      403,
      "urn:ietf:params:acme:error:unauthorized",
      "Invalid response from http://a.example.com/.well-known/acme-challenge/tok [203.0.113.9]: 404",
    );

  it("maps a problem document to CERT_ACME_FAILED", async () => {
    const ca = caWith(nonce("n1"), unauthorized());
    await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
  });

  it("carries the problem type and status only, never the body detail", async () => {
    const ca = caWith(nonce("n1"), unauthorized());
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toContain("unauthorized");
    expect(message).toContain("403");
    expect(message).not.toContain("Invalid response");
    expect(message).not.toContain("203.0.113.9");
    expect(message).not.toContain("well-known");
  });

  it("refuses a non-JSON error body without echoing it", async () => {
    const ca = caWith(
      nonce("n1"),
      new Response("<html><body>Gateway Timeout at edge-42</body></html>", {
        status: 504,
        headers: { "content-type": "text/html" },
      }),
    );
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toBe(
      "ACME operation failed: server rejected the request: unknown problem (status 504)",
    );
    expect(message).not.toContain("edge-42");
    expect(message).not.toContain("html");
  });

  it.each(UNLISTED_PROBLEM_TYPES)(
    "a problem type that is no ACME error type reads unknown problem — $what",
    async ({ type }) => {
      const ca = caWith(nonce("n1"), problem(400, type, "detail"));

      const err = await expectVaultError(
        () => registeredClient(ca).getAuthorization(AUTHZ_URL),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "ACME operation failed: server rejected the request: unknown problem (status 400)",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a listed problem type reads itself with its status", async () => {
    const ca = caWith(nonce("n1"), problem(429, "urn:ietf:params:acme:error:rateLimited", MARKER));

    const err = await expectVaultError(
      () => registeredClient(ca).getAuthorization(AUTHZ_URL),
      ErrorCode.CERT_ACME_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe(
      "ACME operation failed: server rejected the request: urn:ietf:params:acme:error:rateLimited (status 429)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each([
    { what: "a number past every status", status: 1e300, shown: 400 },
    { what: "a fraction", status: 404.5, shown: 400 },
    { what: "99", status: 99, shown: 400 },
    { what: "600", status: 600, shown: 400 },
    { what: "100", status: 100, shown: 100 },
    { what: "599", status: 599, shown: 599 },
  ])(
    "a problem's status reads itself only as an integer from 100 to 599, else the HTTP status — $what",
    async ({ status, shown }) => {
      const ca = caWith(
        nonce("n1"),
        json(
          { type: "urn:ietf:params:acme:error:malformed", status, detail: "detail" },
          { status: 400, headers: { "content-type": "application/problem+json" } },
        ),
      );

      const err = await expectVaultError(
        () => registeredClient(ca).getAuthorization(AUTHZ_URL),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err.message).toBe(
        `ACME operation failed: server rejected the request: urn:ietf:params:acme:error:malformed (status ${shown})`,
      );
    },
  );

  it("carries no problem-type cleaner of its own — the word comes from acme-words.ts (tripwire)", () => {
    const source = readFileSync(new URL("./acme-client.ts", import.meta.url), "utf8");
    expect(source.includes("safeProblemType")).toBe(false);
    expect(source).toContain("acmeProblemWord(");
  });

  it.each([
    { what: "a listed type", type: "urn:ietf:params:acme:error:badPublicKey" },
    { what: "a type that is none", type: MARKER, told: "unknown problem" },
  ])(
    "a refused request's error is an AcmeProblemError that keeps the type — $what",
    async ({ type, told = type }) => {
      const ca = caWith(nonce("n1"), problem(400, type, "detail"));

      const err = await expectVaultError(
        () => makeClient(ca).ensureAccount("ops@example.com"),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err).toBeInstanceOf(AcmeProblemError);
      const { problem: kept, problemStatus } = err as AcmeProblemError;
      expect([kept, problemStatus]).toEqual([told, 400]);
      expect(err.message).toBe(
        `ACME operation failed: server rejected the request: ${told} (status 400)`,
      );
      expect(ca.posts()).toHaveLength(1);
    },
  );

  it.each([
    { what: "directory", answers: [], request: "the directory request" },
    { what: "newNonce", answers: [json(DIRECTORY_BODY)], request: "the newNonce request" },
  ])(
    "a problem that answers no signed request is no AcmeProblemError — $what",
    async ({ answers, request }) => {
      const type = "urn:ietf:params:acme:error:badPublicKey";
      const ca = new FakeCa().enqueue(...answers, problem(400, type, "detail"));

      const err = await expectVaultError(
        () => makeClient(ca).ensureAccount("ops@example.com"),
        ErrorCode.CERT_ACME_FAILED,
      );

      expect(err).not.toBeInstanceOf(AcmeProblemError);
      expect(err.message).toBe(
        `ACME operation failed: server rejected ${request}: ${type} (status 400)`,
      );
      expect(ca.posts()).toHaveLength(0);
    },
  );

  it("refuses a directory response that is not a JSON object", async () => {
    const ca = new FakeCa().enqueue(new Response("not json", { status: 200 }));
    await expect(makeClient(ca).ensureAccount("ops@example.com")).rejects.toThrow(acmeFailed);
  });

  it("maps a directory HTTP error to CERT_ACME_FAILED naming the directory step", async () => {
    const ca = new FakeCa().enqueue(
      problem(500, "urn:ietf:params:acme:error:serverInternal", "stack trace here"),
    );
    const message = await messageOf(() => makeClient(ca).ensureAccount("ops@example.com"));
    expect(message).toContain("serverInternal");
    expect(message).toContain("directory");
    expect(message).not.toContain("stack trace");
  });

  it("wraps a transport failure as CERT_ACME_FAILED naming the origin only", async () => {
    const failing: typeof fetch = () => Promise.reject(new Error("getaddrinfo ENOTFOUND"));
    const client = new AcmeClient({
      directoryUrl: "https://acme.example.com/directory/secret-path",
      accountKeyPem,
      fetchImpl: failing,
    });
    const message = await messageOf(() => client.ensureAccount("ops@example.com"));
    expect(message).toContain("https://acme.example.com");
    expect(message).not.toContain("secret-path");
    expect(message).not.toContain("ENOTFOUND");
  });
});

describe("AcmeClient URL validation", () => {
  it("refuses a plain-HTTP directory URL at construction", () => {
    expect(
      () => new AcmeClient({ directoryUrl: "http://acme.example.com/directory", accountKeyPem }),
    ).toThrow(acmeFailed);
    expect(
      () => new AcmeClient({ directoryUrl: "https://acme.example.com/dir", accountKeyPem }),
    ).not.toThrow();
  });

  it("refuses a directory whose endpoints are not ACME-valid URLs", async () => {
    const ca = new FakeCa().enqueue(
      json({ ...DIRECTORY_BODY, newOrder: "http://internal.example.com/acme/new-order" }),
    );
    await expect(makeClient(ca).ensureAccount("ops@example.com")).rejects.toThrow(acmeFailed);
    expect(ca.calls).toHaveLength(1);
  });

  it("refuses a Location header pointing at a non-ACME URL", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "valid" },
        { status: 201, headers: { location: "http://internal.example.com/acct/1" } },
      ),
    );
    await expect(makeClient(ca).ensureAccount("ops@example.com")).rejects.toThrow(acmeFailed);
  });

  it("refuses authorization URLs read out of an order", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        {
          status: "pending",
          authorizations: ["http://internal.example.com/authz/1"],
          finalize: FINALIZE_URL,
        },
        { status: 201, headers: { location: ORDER_URL, "replay-nonce": "n2" } },
      ),
    );
    await expect(registeredClient(ca).newOrder(["a.example.com"])).rejects.toThrow(acmeFailed);
  });

  it("refuses an authorization whose identifier is not a dns name", async () => {
    for (const identifier of [{ type: "ip", value: "203.0.113.9" }, { value: "a.example.com" }]) {
      const ca = caWith(nonce("n1"), json({ identifier, challenges: [] }));
      await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
    }
  });

  it("refuses challenge URLs read out of an authorization", async () => {
    const ca = caWith(
      nonce("n1"),
      json({
        identifier: { type: "dns", value: "a.example.com" },
        challenges: [{ type: "http-01", url: "http://internal.example.com/chall/1", token: "t" }],
      }),
    );
    await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
  });

  it("validates every caller-supplied URL before a nonce is even spent", async () => {
    const bad = "http://internal.example.com/x";
    const operations: ((client: AcmeClient) => Promise<unknown>)[] = [
      (client) => client.getAuthorization(bad),
      (client) => client.respondChallenge(bad),
      (client) => client.pollOrder(bad),
      (client) => client.finalize(bad, new Uint8Array([1])),
      (client) => client.downloadCertificate(bad),
    ];
    for (const operation of operations) {
      const ca = caWith(nonce("n1"));
      await expect(operation(registeredClient(ca))).rejects.toThrow(acmeFailed);
      expect(ca.posts()).toHaveLength(0);
      expect(ca.heads()).toHaveLength(0);
      expect(ca.calls).toHaveLength(0);
    }
  });

  it("refuses caller-supplied URLs that are not HTTPS or parseable at all", async () => {
    for (const bad of ["file:///etc/passwd", "ftp://acme.example.com/x", "not a url", ""]) {
      const ca = caWith(nonce("n1"));
      await expect(registeredClient(ca).getAuthorization(bad)).rejects.toThrow(acmeFailed);
      expect(ca.calls).toHaveLength(0);
    }
  });

  it("refuses a certificate URL read out of an order", async () => {
    const ca = caWith(
      nonce("n1"),
      json({ status: "valid", certificate: "http://internal.example.com/cert/1" }),
    );
    await expect(registeredClient(ca).pollOrder(ORDER_URL)).rejects.toThrow(acmeFailed);
  });
});

describe("AcmeClient redirects and body size", () => {
  it("asks fetch for manual redirect handling on every request", async () => {
    const ca = caWith(nonce("n1"), json(authorizationBody()));
    await registeredClient(ca).getAuthorization(AUTHZ_URL);
    expect(ca.calls).toHaveLength(3);
    expect(ca.calls.map((call) => call.redirect)).toEqual(["manual", "manual", "manual"]);
  });

  it("refuses a CA redirect instead of following it, and makes no second request", async () => {
    const ca = caWith(
      nonce("n1"),
      new Response(null, {
        status: 302,
        headers: { location: "https://evil.example.com/steal", "replay-nonce": "n2" },
      }),
    );
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toBe(
      "ACME operation failed: the authorization URL answered with redirect status 302, which is not followed",
    );
    expect(message).not.toContain("evil.example.com");
    expect(message).not.toContain("steal");
    expect(ca.posts()).toHaveLength(1);
    expect(ca.calls).toHaveLength(3);
  });

  it("refuses every 3xx, including the ones that look benign", async () => {
    for (const status of [301, 302, 303, 307, 308]) {
      const ca = caWith(
        nonce("n1"),
        new Response(null, { status, headers: { location: "https://evil.example.com/x" } }),
      );
      await expect(registeredClient(ca).getAuthorization(AUTHZ_URL)).rejects.toThrow(acmeFailed);
      expect(ca.calls).toHaveLength(3);
    }
  });

  it("refuses a response whose Content-Length exceeds the 1 MiB cap", async () => {
    const ca = caWith(
      nonce("n1"),
      new Response("{}", { status: 200, headers: { "content-length": "1048577" } }),
    );
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toBe(
      "ACME operation failed: response body from the authorization URL is too large",
    );
  });

  it("refuses a Content-Length-less body that streams past the 1 MiB cap", async () => {
    const chunk = new Uint8Array(64 * 1024);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(chunk);
      },
    });
    const ca = caWith(nonce("n1"), new Response(body, { status: 200 }));
    const message = await messageOf(() => registeredClient(ca).getAuthorization(AUTHZ_URL));
    expect(message).toBe(
      "ACME operation failed: response body from the authorization URL is too large",
    );
  });

  it("accepts a response sitting exactly on the cap", async () => {
    const ca = caWith(
      nonce("n1"),
      new Response(JSON.stringify(authorizationBody()), {
        status: 200,
        headers: { "content-length": "1048576" },
      }),
    );
    const authorization = await registeredClient(ca).getAuthorization(AUTHZ_URL);
    expect(authorization.domain).toBe("a.example.com");
  });
});

describe("AcmeClient — a URL the ACME server named is named by its role", () => {
  it("names the order's finalize URL by its role — the marker in its scheme", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "pending", authorizations: [AUTHZ_URL], finalize: `${MARKER}://x/f` },
        { status: 201, headers: { location: ORDER_URL } },
      ),
    );

    const err = await expectVaultError(
      () => registeredClient(ca).newOrder(["a.example.com"]),
      ErrorCode.CERT_ACME_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe(
      "ACME operation failed: the order response's finalize member must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("names a Location header by its role — the marker in its host", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "valid" },
        { status: 201, headers: { location: `http://${MARKER}.example/acct/1` } },
      ),
    );

    const err = await expectVaultError(
      () => makeClient(ca).ensureAccount("ops@example.com"),
      ErrorCode.CERT_ACME_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe(
      "ACME operation failed: the newAccount response's Location header must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it.each([
    {
      what: "fails",
      answer: (): Promise<Response> => Promise.reject(new Error(MARKER)),
      text: "network request to the certificate URL failed",
    },
    {
      what: "redirects",
      answer: (): Promise<Response> =>
        Promise.resolve(
          new Response(null, { status: 302, headers: { location: `https://${MARKER}.example/x` } }),
        ),
      text: "the certificate URL answered with redirect status 302, which is not followed",
    },
    {
      what: "answers a body over the cap",
      answer: (): Promise<Response> =>
        Promise.resolve(
          new Response("{}", { status: 200, headers: { "content-length": "1048577" } }),
        ),
      text: "response body from the certificate URL is too large",
    },
    {
      what: "answers a body that cannot be read",
      answer: (): Promise<Response> =>
        Promise.resolve(
          new Response(
            new ReadableStream<Uint8Array>({
              pull(controller) {
                controller.error(new Error(MARKER));
              },
            }),
            { status: 200 },
          ),
        ),
      text: "response body from the certificate URL could not be read",
    },
  ])(
    "names the order's certificate URL by its role when the request to it $what — the marker in its host",
    async ({ answer, text }) => {
      const ca = caWith(
        nonce("n1"),
        json(
          { status: "valid", certificate: MARKER_CERTIFICATE_URL },
          { headers: { "replay-nonce": "n2" } },
        ),
      );
      const fetchImpl: typeof fetch = (input, init) =>
        String(input) === MARKER_CERTIFICATE_URL ? answer() : ca.fetch(input, init);
      const client = registeredClient(ca, { fetchImpl });
      const { certificateUrl } = await client.pollOrder(ORDER_URL);

      const err = await expectVaultError(
        () => client.downloadCertificate(certificateUrl as string),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(`ACME operation failed: ${text}`);
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it.each([
    {
      what: "a plain-http directory URL",
      run: (): unknown =>
        new AcmeClient({ directoryUrl: "http://acme.operator.example/directory", accountKeyPem }),
      text: "URL must use HTTPS (plain HTTP is allowed for 127.0.0.1 and [::1] only): http://acme.operator.example",
    },
    {
      what: "a directory request that fails",
      run: (): Promise<string> =>
        new AcmeClient({
          directoryUrl: OPERATOR_DIRECTORY_URL,
          accountKeyPem,
          fetchImpl: () => Promise.reject(new Error("socket hang up")),
        }).ensureAccount("ops@example.com"),
      text: "network request to https://acme.operator.example failed",
    },
    {
      what: "a directory that redirects",
      run: (): Promise<string> =>
        new AcmeClient({
          directoryUrl: OPERATOR_DIRECTORY_URL,
          accountKeyPem,
          fetchImpl: () =>
            Promise.resolve(
              new Response(null, {
                status: 302,
                headers: { location: "https://elsewhere.example/" },
              }),
            ),
        }).ensureAccount("ops@example.com"),
      text: "https://acme.operator.example answered with redirect status 302, which is not followed",
    },
  ])(
    "still names the operator's own directory URL by its origin — $what",
    async ({ run, text }) => {
      const err = await expectVaultError(run, ErrorCode.CERT_ACME_FAILED);

      expect(err.message).toBe(`ACME operation failed: ${text}`);
    },
  );
});

describe("AcmeClient — plain HTTP by the directory's own scheme", () => {
  const LOCAL_PORT = "http://127.0.0.1:9/x";
  const LOCAL_DIRECTORY_URL = "http://127.0.0.1:14000/directory";
  const refusalOf = (role: string): string =>
    `ACME operation failed: ${role} must use HTTPS (plain HTTP is allowed under a plain HTTP directory only)`;
  const OPERATIONS: { role: string; run: (client: AcmeClient) => Promise<unknown> }[] = [
    { role: "the authorization URL", run: (client) => client.getAuthorization(LOCAL_PORT) },
    { role: "the challenge URL", run: (client) => client.respondChallenge(LOCAL_PORT) },
    { role: "the order URL", run: (client) => client.pollOrder(LOCAL_PORT) },
    {
      role: "the finalize URL",
      run: (client) => client.finalize(LOCAL_PORT, new Uint8Array([1])),
    },
    { role: "the certificate URL", run: (client) => client.downloadCertificate(LOCAL_PORT) },
  ];

  it("a finalize URL on a local port, answered under an HTTPS directory, is refused with the order and gets no request", async () => {
    const ca = caWith(
      nonce("n1"),
      json(
        { status: "pending", authorizations: [AUTHZ_URL], finalize: "http://127.0.0.1:9/finalize" },
        { status: 201, headers: { location: ORDER_URL, "replay-nonce": "n2" } },
      ),
      json({ status: "processing" }),
    );
    const client = registeredClient(ca);

    const outcome = await client
      .newOrder(["a.example.com"])
      .then((order) => client.finalize(order.finalizeUrl, new Uint8Array([1])))
      .catch((err: unknown) => err);

    expect(ca.calls.map(({ url }) => url)).toEqual([DIRECTORY_URL, NEW_NONCE_URL, NEW_ORDER_URL]);
    expect(outcome).toMatchObject({
      code: ErrorCode.CERT_ACME_FAILED,
      message: refusalOf("the order response's finalize member"),
    });
  });

  it.each(OPERATIONS)(
    "$role a caller hands an HTTPS directory's client is refused on a local port before a request",
    async ({ role, run }) => {
      const ca = caWith(nonce("n1"), json({}));

      const message = await messageOf(() => run(registeredClient(ca)));

      expect(ca.calls).toEqual([]);
      expect(message).toBe(refusalOf(role));
    },
  );

  it.each([LOCAL_PORT, "http://[::1]:9/x"])(
    "an account URL of plain HTTP is not restored on an HTTPS directory's client: %s",
    async (url) => {
      const client = makeClient(new FakeCa());

      const message = await messageOf(async () => {
        client.accountUrl = url;
      });

      expect(message).toBe(refusalOf("the account URL"));
      expect(client.accountUrl).toBeNull();
    },
  );

  it("the request itself refuses such a URL too, whatever judged it before", async () => {
    const ca = new FakeCa().enqueue(json({}));
    const client = makeClient(ca) as unknown as {
      request(url: string, init: RequestInit, target: string): Promise<unknown>;
    };

    const message = await messageOf(() =>
      client.request(LOCAL_PORT, { method: "HEAD" }, "the newNonce URL"),
    );

    expect(ca.calls).toEqual([]);
    expect(message).toBe(refusalOf("the newNonce URL"));
  });

  it("control: a client of a plain HTTP directory takes each of them, on another port too", async () => {
    for (const { run } of OPERATIONS) {
      const ca = caWith(nonce("n1"), json({ status: "valid" }));
      const client = makeClient(ca, { directoryUrl: LOCAL_DIRECTORY_URL });
      client.accountUrl = LOCAL_PORT;

      await run(client).catch(() => undefined);

      expect(ca.posts().map(({ url }) => url)).toEqual([LOCAL_PORT]);
    }
  });
});

describe("AcmeClient challenge polling", () => {
  it("polls the challenge until it turns valid", async () => {
    const ca = caWith(
      nonce("n1"),
      json({ status: "pending" }, { headers: { "replay-nonce": "n2" } }),
      json({ status: "processing" }, { headers: { "replay-nonce": "n3" } }),
      json({ status: "valid" }, { headers: { "replay-nonce": "n4" } }),
    );
    await registeredClient(ca).respondChallenge(HTTP01_URL);
    expect(ca.posts()).toHaveLength(3);
    expect(payloadOf(at(ca.posts(), 0))).toEqual({});
    expect(jwsOf(at(ca.posts(), 1)).payload).toBe("");
    expect(jwsOf(at(ca.posts(), 2)).payload).toBe("");
  });

  it("returns immediately when the response POST already reports valid", async () => {
    const ca = caWith(nonce("n1"), json({ status: "valid" }));
    await registeredClient(ca).respondChallenge(HTTP01_URL);
    expect(ca.posts()).toHaveLength(1);
  });

  it("reports an invalid challenge by its error type, never its detail", async () => {
    const ca = caWith(
      nonce("n1"),
      json({
        status: "invalid",
        error: {
          type: "urn:ietf:params:acme:error:incorrectResponse",
          status: 403,
          detail: "the key authorization file at /var/secret/tok was wrong",
        },
      }),
    );
    const message = await messageOf(() => registeredClient(ca).respondChallenge(HTTP01_URL));
    expect(message).toContain("incorrectResponse");
    expect(message).toContain("status 403");
    expect(message).not.toContain("/var/secret/tok");
  });

  it("omits the status suffix when the challenge error carries no status", async () => {
    const ca = caWith(
      nonce("n1"),
      json({ status: "invalid", error: { type: "urn:ietf:params:acme:error:dns" } }),
    );
    const message = await messageOf(() => registeredClient(ca).respondChallenge(HTTP01_URL));
    expect(message).toContain("urn:ietf:params:acme:error:dns");
    expect(message).not.toContain("status");
  });

  it.each(UNLISTED_PROBLEM_TYPES)(
    "a challenge error whose type is no ACME error type reads unknown problem — $what",
    async ({ type }) => {
      const ca = caWith(
        nonce("n1"),
        json({ status: "invalid", error: { type, status: 403, detail: "detail" } }),
      );

      const err = await expectVaultError(
        () => registeredClient(ca).respondChallenge(HTTP01_URL),
        ErrorCode.CERT_ACME_FAILED,
      );

      expectAbsent(err.message, MARKER);
      expect(err.message).toBe(
        "ACME operation failed: challenge failed validation: unknown problem (status 403)",
      );
      expect([err.details, err.cause]).toEqual([undefined, undefined]);
    },
  );

  it("a challenge error of a listed type reads itself with its status", async () => {
    const ca = caWith(
      nonce("n1"),
      json({
        status: "invalid",
        error: { type: "urn:ietf:params:acme:error:dns", status: 400, detail: MARKER },
      }),
    );

    const err = await expectVaultError(
      () => registeredClient(ca).respondChallenge(HTTP01_URL),
      ErrorCode.CERT_ACME_FAILED,
    );

    expectAbsent(err.message, MARKER);
    expect(err.message).toBe(
      "ACME operation failed: challenge failed validation: urn:ietf:params:acme:error:dns (status 400)",
    );
    expect([err.details, err.cause]).toEqual([undefined, undefined]);
  });

  it("says so plainly when an invalid challenge carries no error object", async () => {
    const ca = caWith(nonce("n1"), json({ status: "invalid" }));
    const message = await messageOf(() => registeredClient(ca).respondChallenge(HTTP01_URL));
    expect(message).toContain("no reason given");
  });

  it("caps challenge polling at thirty polls after the initial response", async () => {
    const ca = caWith(
      nonce("n1"),
      ...Array.from({ length: 31 }, (_unused, index) =>
        json({ status: "pending" }, { headers: { "replay-nonce": `p${index}` } }),
      ),
    );
    await expect(registeredClient(ca).respondChallenge(HTTP01_URL)).rejects.toThrow(acmeFailed);
    expect(ca.posts()).toHaveLength(31);
  });
});

describe("AcmeClient order polling", () => {
  it("returns a ready order without waiting for a certificate", async () => {
    const ca = caWith(nonce("n1"), json({ status: "ready", finalize: FINALIZE_URL }));
    expect(await registeredClient(ca).pollOrder(ORDER_URL)).toEqual({ status: "ready" });
  });

  it("returns an invalid order rather than throwing", async () => {
    const ca = caWith(nonce("n1"), json({ status: "invalid" }));
    expect(await registeredClient(ca).pollOrder(ORDER_URL)).toEqual({ status: "invalid" });
  });

  it("throws after thirty polls of an order that stays processing", async () => {
    const ca = caWith(
      nonce("n1"),
      ...Array.from({ length: 30 }, (_unused, index) =>
        json({ status: "processing" }, { headers: { "replay-nonce": `p${index}` } }),
      ),
    );
    await expect(registeredClient(ca).pollOrder(ORDER_URL)).rejects.toThrow(acmeFailed);
    expect(ca.posts()).toHaveLength(30);
  });
});

describe("AcmeClient finalize and download", () => {
  it("refuses an empty CSR before touching the network", async () => {
    const ca = new FakeCa();
    await expect(registeredClient(ca).finalize(FINALIZE_URL, new Uint8Array())).rejects.toThrow(
      acmeFailed,
    );
    expect(ca.calls).toHaveLength(0);
  });

  it("base64url-encodes DER bytes that base64 would render with + and /", async () => {
    const csrDer = new Uint8Array([0xfb, 0xff, 0xbe, 0x00]);
    const ca = caWith(nonce("n1"), json({ status: "processing" }));
    await registeredClient(ca).finalize(FINALIZE_URL, csrDer);
    const csr = payloadOf(at(ca.posts(), 0))["csr"];
    expect(csr).toBe("-_--AA");
    expect(Buffer.from(String(csr), "base64url")).toEqual(Buffer.from(csrDer));
  });

  it("refuses a certificate response that carries no PEM certificate", async () => {
    const ca = caWith(nonce("n1"), new Response("nope", { status: 200 }));
    await expect(registeredClient(ca).downloadCertificate(CERTIFICATE_URL)).rejects.toThrow(
      acmeFailed,
    );
  });
});

describe("AcmeClient Retry-After", () => {
  const delaysFor = async (
    retryAfter: string | null,
    maxRetryAfterMs: number,
  ): Promise<number[]> => {
    const headers: Record<string, string> = { "replay-nonce": "n2" };
    if (retryAfter !== null) headers["retry-after"] = retryAfter;
    const ca = caWith(
      nonce("n1"),
      json({ status: "processing" }, { headers }),
      json({ status: "valid", certificate: CERTIFICATE_URL }),
    );
    delays.length = 0;
    await registeredClient(ca, { maxRetryAfterMs }).pollOrder(ORDER_URL);
    return [...delays];
  };

  it("honours delta-seconds and clamps the wait to maxRetryAfterMs", async () => {
    expect(await delaysFor("120", 40)).toEqual([40]);
  });

  it("skips the wait entirely when the server asks for zero seconds", async () => {
    expect(await delaysFor("0", 5_000)).toEqual([]);
  });

  it("parses an HTTP-date Retry-After that has already passed", async () => {
    const past = new Date(Date.now() - 60_000).toUTCString();
    expect(await delaysFor(past, 5_000)).toEqual([]);
  });

  it("falls back to a one-second poll interval when the header is absent or unusable", async () => {
    expect(await delaysFor(null, 5_000)).toEqual([1000]);
    expect(await delaysFor("soon", 0)).toEqual([]);
  });
});

describe("AcmeClient over the vault's own fetch", () => {
  const CERTS = join(import.meta.dirname, "..", "..", "..", "core", "src", "__fixtures__", "certs");
  const PAIR = {
    cert: readFileSync(join(CERTS, "second-ca-cert.pem"), "utf8"),
    key: readFileSync(join(CERTS, "second-ca-key.pem"), "utf8"),
  };
  const trusted = getCACertificates("default");
  beforeAll(() => setDefaultCACertificates([...trusted, PAIR.cert]));
  afterAll(() => setDefaultCACertificates(trusted));

  const closers: (() => unknown)[] = [];
  afterEach(async () => {
    for (const close of closers.splice(0).reverse()) await close();
  });

  const listening = async (server: Server): Promise<number> => {
    const { port, close } = await listenOnLoopback(server);
    closers.push(close);
    return port;
  };

  const originAt = (port: number): string => `https://127.0.0.1:${String(port)}`;
  const accountAt = (port: number, fetchImpl?: typeof fetch): Promise<string> =>
    new AcmeClient({
      directoryUrl: `${originAt(port)}/directory`,
      accountKeyPem,
      fetchImpl,
    }).ensureAccount("ops@example.com");

  it("a refused negotiation leaves as PQ_KEY_EXCHANGE_REQUIRED, nothing agreed to and no request sent", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);

    const refusal = await expectVaultError(
      () => accountAt(server.port, vaultFetch({ pqKeyExchange: true })),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("refused").message);
    expect([server.agreed, server.requests]).toEqual([0, 0]);
  });

  it.each([
    { what: "a dead port", start: deadPort },
    {
      what: "a reset in the handshake",
      start: () =>
        listening(createTcpServer((socket) => socket.once("data", () => socket.resetAndDestroy()))),
    },
    {
      what: "a certificate no trusted CA signed",
      start: () => {
        setDefaultCACertificates([...rootCertificates]);
        closers.push(() => setDefaultCACertificates([...trusted, PAIR.cert]));
        return listening(createHttpsServer({ ...PAIR, ...pqPeerOptions("hybrid-only") }));
      },
    },
    {
      what: "an alert 40 after the agreed handshake",
      start: async () => {
        const { port, close } = await startLateAlertServer(PAIR);
        closers.push(close);
        return port;
      },
    },
  ])("$what stays CERT_ACME_FAILED under the requirement", async ({ start }) => {
    const port = await start();

    const message = await messageOf(() => accountAt(port, vaultFetch({ pqKeyExchange: true })));

    expect(message).toBe(`ACME operation failed: network request to ${originAt(port)} failed`);
  });

  it("without a fetchImpl the client calls no global fetch and is served", async () => {
    const server = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(server.close);
    const globalFetch = vi.fn(globalThis.fetch);
    vi.stubGlobal("fetch", globalFetch);
    closers.push(() => vi.unstubAllGlobals());

    const message = await messageOf(() => accountAt(server.port));

    expect(message).toBe(
      "ACME operation failed: directory response is missing the newNonce member",
    );
    expect(server.requests).toBe(1);
    expect(globalFetch).toHaveBeenCalledTimes(0);
  });

  it("without a fetchImpl a redirect is refused and not followed", async () => {
    const elsewhere = await startPqHttpsServer("classical-tls13", PAIR);
    closers.push(elsewhere.close);
    const port = await listening(
      createHttpsServer(PAIR, (_req, res) => {
        res.writeHead(302, { location: `${originAt(elsewhere.port)}/directory` });
        res.end();
      }),
    );

    const message = await messageOf(() => accountAt(port));

    expect(message).toBe(
      `ACME operation failed: ${originAt(port)} answered with redirect status 302, which is not followed`,
    );
    expect(elsewhere.agreed).toBe(0);
  });

  it("a redirect's body is cancelled unread, its HTTP/2 stream ended at the CA", async () => {
    const ca = createSecureServer(PAIR);
    const streamEnded = new Promise<number | undefined>((resolve) => {
      ca.on("stream", (stream: ServerHttp2Stream) => {
        stream.on("error", () => undefined);
        stream.on("close", () => resolve(stream.rstCode));
        stream.respond({ ":status": 302, location: "https://elsewhere.example/" });
        stream.end(Buffer.alloc(5_000_000, "a"));
      });
    });
    const port = await listening(ca);
    const send = vaultFetch({ pqKeyExchange: false });
    const answers: Response[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const answer = await send(input, init);
      answers.push(answer);
      return answer;
    };

    const message = await messageOf(() => accountAt(port, fetchImpl));

    expect(message).toBe(
      `ACME operation failed: ${originAt(port)} answered with redirect status 302, which is not followed`,
    );
    // Asked before the stream's end is awaited: the request's own deadline would end an uncancelled one too.
    const left = await answers[0]?.body?.getReader().read();
    expect(left?.done).toBe(true);
    expect(await streamEnded).toBe(http2Constants.NGHTTP2_CANCEL);
  });
});
