import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import type { CallerContext, InjectionPolicyInput } from "@harpoc/shared";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyLease, ProxyTarget } from "./vault-engine.js";
import {
  makeApiKey,
  nonReadAuditCount,
  registerAgents,
  secretUseRows,
} from "./__fixtures__/engine-seams.js";
import { proxyCaller, throwingField } from "./__fixtures__/proxy-suite.js";
import { internals } from "./__fixtures__/render-suite.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

const PLAINTEXT = "123456:path-placement-credential";
const NAME = "tg";
const HANDLE = `secret://${NAME}`;
const ORIGIN = "https://api.telegram.org";
const TARGET: ProxyTarget = { method: "GET", origin: ORIGIN, path: "/botharpoc:tg/getUpdates" };
const ELSEWHERE: ProxyTarget = {
  method: "POST",
  origin: "https://evil.example.com",
  path: "/botharpoc:tg/collect",
};
const PLAIN: ProxyTarget = {
  method: "GET",
  origin: "https://127.0.0.1:9000",
  path: "/botharpoc:tg/getMe",
  plainOrigin: "http://127.0.0.1:9000",
};
const ALLOWLIST = [`${ORIGIN}/botharpoc:tg/*`, "http://127.0.0.1:9000/*"];
const LONGEST = "A-Za.z_0~9".padEnd(32, "x");
const PATH_DENIED = `Placeholder refused for ${ORIGIN}: the secret is not enabled for this position in the path (harpoc secret allow --proxy-path [prefix])`;
const PROXY_DENIED = `Placeholder refused for ${ORIGIN}: the secret is not enabled for the egress proxy (harpoc secret allow --proxy)`;
const pathOnly = (origin: string): string =>
  `Placeholder refused for ${origin}: the secret is enabled for a position in the path alone (harpoc secret allow --no-proxy-path lifts it)`;
const MALFORMED_TARGET =
  "Invalid proxy target: an https origin and a path without query or fragment";

let tempDir: string;
let engine: VaultEngine;
let secretId: string;

const alice = (): CallerContext => proxyCaller("alice");

/** `secret://tg` opted in to the proxy for `ALLOWLIST` with `prefix` as its `proxy_path_prefix`. */
async function optIn(
  prefix: string | null,
  extra: Partial<InjectionPolicyInput> = { proxy: true },
): Promise<void> {
  await engine.setInjectionPolicy(HANDLE, {
    url_allowlist: ALLOWLIST,
    proxy_path_prefix: prefix,
    ...extra,
  });
}

const at = (pathPrefix: string, base: ProxyTarget = TARGET): ProxyTarget => ({
  ...base,
  pathPrefix,
});

const requestOf = (target: ProxyTarget): Record<string, unknown> => ({
  context: "proxy",
  method: target.method,
  origin: target.origin,
  path: target.path,
});

function decryptSpy(): MockInstance {
  return vi.spyOn(
    internals<{ secretManager: { getSecretValue: () => unknown } }>(engine).secretManager,
    "getSecretValue",
  );
}

const checkRows = () => engine.queryAudit({ eventType: AuditEventType.SECRET_CHECK });

beforeEach(async () => {
  tempDir = join(
    tmpdir(),
    `harpoc-proxy-path-${Date.now()}-${Math.random().toString(36).slice(2)}`,
  );
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  secretId = await makeApiKey(engine, NAME, PLAINTEXT);
  registerAgents(engine, "alice");
  engine.grantPolicy(
    { secretId, principalType: "agent", principalId: "alice", permissions: ["use"] },
    "test-admin",
  );
});

afterEach(async () => {
  vi.restoreAllMocks();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("resolveForProxy — the path opt-in refuses a path placement whose prefix is not the policy's", () => {
  it.each([
    { policy: null, asked: "", label: 'no path opt-in (null) against a whole segment ("")' },
    { policy: null, asked: "bot", label: "no path opt-in (null) against bot" },
    { policy: null, asked: LONGEST, label: "no path opt-in (null) against 32 characters" },
    { policy: "", asked: "bot", label: 'a whole segment ("") against bot' },
    { policy: "bot", asked: "", label: 'bot against a whole segment ("")' },
    { policy: "bot", asked: "Bot", label: "bot against Bot: the comparison counts case" },
    { policy: "bot", asked: "BOT", label: "bot against BOT" },
    { policy: "bot", asked: "bo", label: "bot against its beginning bo" },
    { policy: "bot", asked: "bott", label: "bot against bott, which begins with it" },
    {
      policy: LONGEST,
      asked: LONGEST.toLowerCase(),
      label: "32 characters against their lower case",
    },
  ])(
    "$label: PROXY_PLACEHOLDER_DENIED (403) before the decrypt, one failed secret.use row of the request's keys and the code, no key for the prefix, its own text naming the origin and no path",
    async ({ policy, asked }) => {
      await optIn(policy);
      const decrypt = decryptSpy();

      const err = await expectVaultError(
        () => engine.resolveForProxy(HANDLE, alice(), at(asked)),
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      );

      expect([err.statusCode, err.message]).toStrictEqual([403, PATH_DENIED]);
      expect(decrypt).toHaveBeenCalledTimes(0);
      expect(
        secretUseRows(engine).map((row) => [row.success, row.secret_id, row.detail]),
      ).toStrictEqual([
        [
          false,
          secretId,
          { ...requestOf(TARGET), error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" },
        ],
      ]);
    },
  );

  it("is judged before the allowlist: a refused prefix on an origin outside the allowlist is the path opt-in's refusal", async () => {
    await optIn("bot");

    const err = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), at("", ELSEWHERE)),
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );

    expect(err.message).toBe(
      "Placeholder refused for https://evil.example.com: the secret is not enabled for this position in the path (harpoc secret allow --proxy-path [prefix])",
    );
    expect(secretUseRows(engine).map((row) => row.detail?.error)).toStrictEqual([
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    ]);
  });

  it("is judged before the plain reading: on a target whose plain reading would hold, the use's and the check's refusal rows name the https origin, without plain_http", async () => {
    await optIn(null);
    const refused = {
      ...requestOf(PLAIN),
      error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
      interface: "proxy",
    };

    const used = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), at("bot", PLAIN)),
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );
    const checked = await engine.checkForProxy(HANDLE, alice(), at("bot", PLAIN));

    expect([used.message, checked]).toStrictEqual([
      "Placeholder refused for https://127.0.0.1:9000: the secret is not enabled for this position in the path (harpoc secret allow --proxy-path [prefix])",
      {
        allowed: false,
        error: ErrorCode.PROXY_PLACEHOLDER_DENIED,
        policy_updated_at: expect.any(Number),
      },
    ]);
    expect(secretUseRows(engine).map((row) => row.detail)).toStrictEqual([refused]);
    expect(checkRows().map((row) => row.detail)).toStrictEqual([refused]);
  });

  it("needs the proxy opt-in too: a secret whose policy names bot and has no proxy opt-in is refused by the proxy opt-in's refusal, its text and row", async () => {
    await optIn("bot", { proxy: false });
    const decrypt = decryptSpy();

    const err = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), at("bot")),
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );

    expect(err.message).toBe(PROXY_DENIED);
    expect(decrypt).toHaveBeenCalledTimes(0);
    expect(secretUseRows(engine).map((row) => row.detail)).toStrictEqual([
      { ...requestOf(TARGET), error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" },
    ]);
  });

  it("leaves the allowlist asked after it: a prefix the policy names on an origin outside the allowlist is URL_NOT_ALLOWED with its row", async () => {
    await optIn("bot");
    const decrypt = decryptSpy();

    const err = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), at("bot", ELSEWHERE)),
      ErrorCode.URL_NOT_ALLOWED,
    );

    expect(err.message).toBe("URL not in secret allowlist: https://evil.example.com");
    expect(decrypt).toHaveBeenCalledTimes(0);
    expect(secretUseRows(engine).map((row) => row.detail)).toStrictEqual([
      { ...requestOf(ELSEWHERE), error: ErrorCode.URL_NOT_ALLOWED, interface: "proxy" },
    ]);
  });
});

describe("resolveForProxy — a secret with a path opt-in is brokered in the path alone: a target without a pathPrefix is refused for it", () => {
  it.each([
    { policy: "", target: TARGET, label: 'a whole segment ("")' },
    { policy: "bot", target: TARGET, label: "bot" },
    {
      policy: "bot",
      target: { ...TARGET, pathPrefix: undefined },
      label: "bot, the key undefined",
    },
  ])(
    "a target without a pathPrefix under $label: PROXY_PLACEHOLDER_DENIED (403) before the decrypt, one failed secret.use row of the request's keys and the code, no key for the prefix, its own text naming the origin alone",
    async ({ policy, target }) => {
      await optIn(policy);
      const decrypt = decryptSpy();

      const err = await expectVaultError(
        () => engine.resolveForProxy(HANDLE, alice(), target),
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      );

      expect([err.statusCode, err.message, err.details]).toStrictEqual([
        403,
        pathOnly(ORIGIN),
        undefined,
      ]);
      expect(decrypt).toHaveBeenCalledTimes(0);
      expect(
        secretUseRows(engine).map((row) => [row.success, row.secret_id, row.detail]),
      ).toStrictEqual([
        [
          false,
          secretId,
          { ...requestOf(TARGET), error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" },
        ],
      ]);
    },
  );

  it.each([
    { target: ELSEWHERE, label: "an origin outside the allowlist" },
    { target: PLAIN, label: "a target whose plain reading would hold" },
  ])(
    "is judged where the other path refusal is, before the plain reading and the allowlist: on $label the refusal and its row name the https origin, without plain_http",
    async ({ target }) => {
      await optIn("bot");
      const decrypt = decryptSpy();

      const err = await expectVaultError(
        () => engine.resolveForProxy(HANDLE, alice(), target),
        ErrorCode.PROXY_PLACEHOLDER_DENIED,
      );

      expect(err.message).toBe(pathOnly(target.origin));
      expect(decrypt).toHaveBeenCalledTimes(0);
      expect(secretUseRows(engine).map((row) => row.detail)).toStrictEqual([
        { ...requestOf(target), error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" },
      ]);
    },
  );

  it("needs the proxy opt-in first: a secret whose policy names bot and has no proxy opt-in is refused by the proxy opt-in's refusal, its text and row", async () => {
    await optIn("bot", { proxy: false });

    const err = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), TARGET),
      ErrorCode.PROXY_PLACEHOLDER_DENIED,
    );

    expect(err.message).toBe(PROXY_DENIED);
    expect(secretUseRows(engine).map((row) => row.detail)).toStrictEqual([
      { ...requestOf(TARGET), error: ErrorCode.PROXY_PLACEHOLDER_DENIED, interface: "proxy" },
    ]);
  });
});

describe("resolveForProxy — the path opt-in admits the policy's prefix alone, and the lease names it", () => {
  /** The lease holds the value, and its completion writes one succeeded row: the request's keys, `detail`, and no other. */
  function admitted(lease: ProxyLease, target: ProxyTarget, detail: object): void {
    expect(Buffer.from(lease.value).equals(Buffer.from(PLAINTEXT))).toBe(true);
    lease.complete({ status: 200, sanitized: false });
    expect(
      secretUseRows(engine).map((row) => [row.success, row.secret_id, row.detail]),
    ).toStrictEqual([[true, secretId, { ...requestOf(target), ...detail, interface: "proxy" }]]);
  }

  it.each([
    { prefix: "", label: 'a whole segment ("")' },
    { prefix: "bot", label: "bot" },
    { prefix: LONGEST, label: "32 characters" },
  ])(
    "$label in the policy and the target: a lease that carries the prefix it approved, and a row of the request's keys and its status, no key for the prefix",
    async ({ prefix }) => {
      await optIn(prefix);

      const lease = await engine.resolveForProxy(HANDLE, alice(), at(prefix));

      expect("pathPrefix" in lease).toBe(true);
      expect(lease.pathPrefix).toBe(prefix);
      admitted(lease, TARGET, { status: 200 });
    },
  );

  it("bot on the plain reading: a lease that carries plainHttp and the prefix, its row naming the http origin", async () => {
    await optIn("bot");

    const lease = await engine.resolveForProxy(HANDLE, alice(), at("bot", PLAIN));

    expect([lease.plainHttp, lease.pathPrefix]).toStrictEqual([true, "bot"]);
    admitted(lease, PLAIN, {
      origin: "http://127.0.0.1:9000",
      plain_http: true,
      status: 200,
    });
  });

  it.each([
    { target: TARGET, label: "no path opt-in (null)" },
    {
      target: { ...TARGET, pathPrefix: undefined },
      label: "no path opt-in (null), the key undefined",
    },
  ])(
    "a target without a pathPrefix under $label is judged as before: admitted, its lease carrying no pathPrefix",
    async ({ target }) => {
      await optIn(null);

      const lease = await engine.resolveForProxy(HANDLE, alice(), target);

      expect("pathPrefix" in lease).toBe(false);
      admitted(lease, TARGET, { status: 200 });
    },
  );

  it("reads the target's pathPrefix once: a getter that answers bot first and a whole segment after is judged by its first answer", async () => {
    await optIn("bot");
    let reads = 0;
    const target = Object.defineProperty({ ...TARGET }, "pathPrefix", {
      enumerable: true,
      get: () => (reads++ === 0 ? "bot" : ""),
    });

    const lease = await engine.resolveForProxy(HANDLE, alice(), target);

    expect([reads, lease.pathPrefix]).toStrictEqual([1, "bot"]);
    admitted(lease, TARGET, { status: 200 });
  });
});

describe("resolveForProxy and checkForProxy — a pathPrefix that is no string proxyPathPrefixSchema takes is the malformed target", () => {
  it.each([
    { shape: "null, the policy's opt-out", prefix: null },
    { shape: "a number", prefix: 7 },
    { shape: "a boolean", prefix: true },
    { shape: "an array holding a prefix", prefix: ["bot"] },
    { shape: "an object", prefix: {} },
    { shape: "33 characters", prefix: "b".repeat(33) },
    { shape: "a slash", prefix: "bot/x" },
    { shape: "a colon", prefix: "bot:" },
    { shape: "a percent escape", prefix: "%2F" },
    { shape: "a space", prefix: "bo t" },
    { shape: "a character outside ASCII", prefix: "bøt" },
  ])("$shape: both INVALID_INPUT with the malformed target's text, no row", async ({ prefix }) => {
    await optIn(null);
    const target = { ...TARGET, pathPrefix: prefix } as unknown as ProxyTarget;
    const before = nonReadAuditCount(engine);

    const used = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), target),
      ErrorCode.INVALID_INPUT,
    );
    const checked = await expectVaultError(
      () => engine.checkForProxy(HANDLE, alice(), target),
      ErrorCode.INVALID_INPUT,
    );

    expect([used.message, checked.message]).toStrictEqual([MALFORMED_TARGET, MALFORMED_TARGET]);
    expect(nonReadAuditCount(engine)).toBe(before);
    expect(checkRows()).toHaveLength(0);
  });

  it("a target whose pathPrefix getter throws: both INVALID_INPUT with the malformed target's text, no row", async () => {
    await optIn("bot");
    const before = nonReadAuditCount(engine);

    const used = await expectVaultError(
      () => engine.resolveForProxy(HANDLE, alice(), throwingField(at("bot"), "pathPrefix")),
      ErrorCode.INVALID_INPUT,
    );
    const checked = await expectVaultError(
      () => engine.checkForProxy(HANDLE, alice(), throwingField(at("bot"), "pathPrefix")),
      ErrorCode.INVALID_INPUT,
    );

    expect([used.message, checked.message]).toStrictEqual([MALFORMED_TARGET, MALFORMED_TARGET]);
    expect(nonReadAuditCount(engine)).toBe(before);
  });
});
