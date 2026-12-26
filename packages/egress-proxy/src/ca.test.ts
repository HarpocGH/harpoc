import { X509Certificate } from "node:crypto";
import { duplexPair } from "node:stream";
import { TLSSocket, connect as tlsConnect } from "node:tls";
import type { ConnectionOptions, SecureContext } from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";
import { createCa, issueLeaf } from "@harpoc/cert-manager";
import { ErrorCode } from "@harpoc/shared";
import {
  DEFAULT_LEAF_CACHE_SIZE,
  DEFAULT_LEAF_TTL_MS,
  createLeafCache,
  hostPermitted,
} from "./ca.js";
import type { CaChain, LeafIssuer, ProxyCaOptions } from "./ca.js";
import { p256Ca, p256Root } from "./__fixtures__/core-ca.js";
import { expectVaultError } from "@harpoc/test-utils";

const HOSTS = ["localhost", "127.0.0.1", "::1", "api.github.com"];
const CA = createCa({ permittedHosts: HOSTS, validityDays: 30 });
const CLASSICAL = createCa({ permittedHosts: HOSTS, validityDays: 29, algorithm: "p-384" });
const DAY_MS = 86_400_000;

function cacheWith(extra: Partial<ProxyCaOptions> = {}): {
  cache: ReturnType<typeof createLeafCache>;
  issue: Mock<LeafIssuer>;
} {
  const issue = vi.fn<LeafIssuer>(issueLeaf);
  const cache = createLeafCache({
    ca: { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS, ...extra },
    issue,
  });
  return { cache, issue };
}

const NO_SUCH_CHAIN = "Egress proxy: the leaf cache holds no chain of that name";

interface Handshake {
  protocol: string | null;
  type: string | undefined;
  curve: string | undefined;
  /** Whether the client's `session` was resumed. */
  reused: boolean;
  /** The last session the server's tickets gave the client. */
  session: Buffer | undefined;
}

/** A cache on both CAs. */
function bothChains(): ReturnType<typeof cacheWith> {
  const issue = vi.fn<LeafIssuer>(issueLeaf);
  const cache = createLeafCache({
    ca: { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS },
    classical: { certPem: CLASSICAL.certPem, keyPem: CLASSICAL.keyPem },
    issue,
  });
  return { cache, issue };
}

/** One TLS handshake in memory against `context`, as the proxy wraps a tunnel's socket: what the client was given. */
function handshake(
  context: SecureContext,
  ca: string | string[],
  client: ConnectionOptions = {},
): Promise<Handshake> {
  const [near, far] = duplexPair();
  const server = new TLSSocket(far, { isServer: true, secureContext: context });
  server.on("error", () => server.destroy());
  server.once("secure", () => server.write("x"));
  return new Promise((resolve, reject) => {
    const tls = tlsConnect({ socket: near, ca, host: "127.0.0.1", ...client });
    let session: Buffer | undefined;
    let read = false;
    // Node hands a first handshake's session out before the server's byte or after it, by its release.
    const settle = (): void => {
      if (!read || (session === undefined && client.session === undefined)) return;
      const key = tls.getPeerX509Certificate()?.publicKey;
      resolve({
        protocol: tls.getProtocol(),
        type: key?.asymmetricKeyType,
        curve: key?.asymmetricKeyDetails?.namedCurve,
        reused: tls.isSessionReused(),
        session,
      });
      tls.destroy();
      server.destroy();
    };
    tls.on("session", (given) => {
      session = given;
      settle();
    });
    tls.once("error", reject);
    tls.once("data", () => {
      read = true;
      settle();
    });
  });
}

afterEach(() => {
  vi.useRealTimers();
});

describe("hostPermitted — the rule the CA's name constraints encode (RFC 5280 § 4.2.1.10)", () => {
  const ca = { hosts: ["github.com", "127.0.0.1", "2001:db8::1"] };

  it.each([
    ["github.com", true],
    ["api.github.com", true],
    ["a.b.github.com", true],
    ["API.GitHub.COM", true],
    ["evilgithub.com", false],
    ["github.com.evil.example", false],
    ["com", false],
    ["github.com.", false],
    ["127.0.0.1", true],
    ["127.0.0.2", false],
    ["2001:db8::1", true],
    ["2001:DB8:0:0:0:0:0:1", true],
    ["2001:db8::2", false],
  ])("%s → %s", (host, permitted) => {
    expect(hostPermitted(ca, host)).toBe(permitted);
  });

  it("a DNS entry never permits an IP literal, nor an IP entry a name", () => {
    expect(hostPermitted({ hosts: ["localhost"] }, "127.0.0.1")).toBe(false);
    expect(hostPermitted({ hosts: ["127.0.0.1"] }, "localhost")).toBe(false);
  });

  it("the stored hosts bound the set under the unconstrained fallback CA too; an empty list permits none", () => {
    const fallback = createCa({ permittedHosts: [], unconstrained: true, validityDays: 7 });
    const stored = {
      certPem: fallback.certPem,
      keyPem: fallback.keyPem,
      hosts: ["localhost"],
      unconstrained: true,
    };
    expect(hostPermitted(stored, "localhost")).toBe(true);
    expect(hostPermitted(stored, "evil.example")).toBe(false);
    expect(hostPermitted({ hosts: [] }, "localhost")).toBe(false);
  });
});

describe("createLeafCache — per-host leaves under the proxy CA", () => {
  it("the defaults: a 7-day leaf, 256 hosts", () => {
    expect(DEFAULT_LEAF_TTL_MS).toBe(7 * DAY_MS);
    expect(DEFAULT_LEAF_CACHE_SIZE).toBe(256);
  });

  it("issues on first use for the lower-cased host with the validity asked, and reuses the leaf after", () => {
    const { cache, issue } = cacheWith();
    const first = cache.contextFor("LocalHost");
    const second = cache.contextFor("localhost");

    expect(second).toBe(first);
    expect(issue).toHaveBeenCalledTimes(1);
    expect(issue.mock.calls[0]?.[1]).toMatchObject({
      host: "localhost",
      validityMs: DEFAULT_LEAF_TTL_MS,
    });
    const leaf = issue.mock.results[0]?.value as ReturnType<LeafIssuer>;
    const cert = new X509Certificate(leaf.certPem);
    expect(cert.checkIssued(new X509Certificate(CA.certPem))).toBe(true);
    expect(cert.checkHost("localhost")).toBe("localhost");
  });

  it("re-issues once half the leaf's validity has passed, not before", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { cache, issue } = cacheWith({ leafTtlMs: 2 * DAY_MS });
    const first = cache.contextFor("localhost");

    vi.advanceTimersByTime(DAY_MS - 1);
    expect(cache.contextFor("localhost")).toBe(first);
    vi.advanceTimersByTime(1);
    expect(cache.contextFor("localhost")).not.toBe(first);
    expect(issue).toHaveBeenCalledTimes(2);
    expect(issue.mock.calls[1]?.[1].now).toEqual(new Date("2026-11-10T12:00:00Z"));
  });

  it("a clock set back before the leaf's issue time re-issues it", () => {
    vi.useFakeTimers({ now: new Date("2026-11-09T12:00:00Z") });
    const { cache, issue } = cacheWith();
    cache.contextFor("localhost");
    vi.setSystemTime(new Date("2026-11-09T11:00:00Z"));
    cache.contextFor("localhost");

    expect(issue).toHaveBeenCalledTimes(2);
  });

  it("holds at most leafCacheSize hosts, evicting the least recently used", () => {
    const { cache, issue } = cacheWith({ leafCacheSize: 2 });
    cache.contextFor("localhost");
    cache.contextFor("127.0.0.1");
    cache.contextFor("localhost");
    cache.contextFor("api.github.com");

    expect(cache.hosts()).toEqual(["localhost", "api.github.com"]);
    cache.contextFor("127.0.0.1");
    expect(issue).toHaveBeenCalledTimes(4);
  });

  it("clear() drops every leaf", () => {
    const { cache, issue } = cacheWith();
    cache.contextFor("localhost");
    cache.clear();
    cache.contextFor("localhost");

    expect(cache.hosts()).toEqual(["localhost"]);
    expect(issue).toHaveBeenCalledTimes(2);
  });

  it.each<[string, ConnectionOptions, string]>([
    ["a client on X25519 alone", { ecdhCurve: "X25519" }, "TLSv1.3"],
    ["a client on TLS 1.2", { maxVersion: "TLSv1.2" }, "TLSv1.2"],
  ])(
    "a P-256 CA serves P-256 leaves on Node's default settings: %s",
    async (_c, client, protocol) => {
      const cache = createLeafCache({ ca: { ...p256Ca(), hosts: ["127.0.0.1"] } });

      expect(cache.keyAlgorithms).toEqual({ primary: "EC P-256" });
      expect(await handshake(cache.contextFor("127.0.0.1"), p256Root(), client)).toMatchObject({
        protocol,
        type: "ec",
        curve: "prime256v1",
      });
    },
  );

  it("one host on two chains is two leaves, each issued once, under its own CA and named by its key", () => {
    const { cache, issue } = bothChains();

    const primary = cache.contextFor("localhost");
    const classical = cache.contextFor("localhost", "classical");

    expect(classical).not.toBe(primary);
    expect(cache.contextFor("LOCALHOST", "primary")).toBe(primary);
    expect(cache.contextFor("LOCALHOST", "classical")).toBe(classical);
    expect(issue.mock.calls.map(([signer]) => signer.keyAlgorithm)).toEqual([
      "ML-DSA-65",
      "EC P-384",
    ]);
    expect(cache.keyAlgorithms).toEqual({ primary: "ML-DSA-65", classical: "EC P-384" });
  });

  it("Both chains share the capacity of 256: with 128 hosts on each the next leaf puts out the least recently used, whichever chain it is on", () => {
    const { cache, issue } = bothChains();
    const names = Array.from({ length: 128 }, (_, i) => `h${String(i)}.example`);
    for (const name of names) {
      cache.contextFor(name, "classical");
      cache.contextFor(name, "primary");
    }
    expect(cache.hosts()).toEqual(names.flatMap((name) => [name, name]));

    cache.contextFor("last.example", "primary");

    expect(cache.hosts()).toHaveLength(DEFAULT_LEAF_CACHE_SIZE);
    expect(cache.hosts().slice(0, 2)).toEqual(["h0.example", "h1.example"]);
    const issued = issue.mock.calls.length;
    cache.contextFor("h0.example", "primary");
    expect(issue).toHaveBeenCalledTimes(issued);
    cache.contextFor("h0.example", "classical");
    expect(issue).toHaveBeenCalledTimes(issued + 1);
  });

  it("the classical chain asked of a cache without one is refused, never answered with the primary's leaf", async () => {
    const { cache, issue } = cacheWith();

    const err = await expectVaultError(
      () => cache.contextFor("localhost", "classical"),
      ErrorCode.INVALID_INPUT,
    );

    expect(err.message).toBe(NO_SUCH_CHAIN);
    expect(issue).toHaveBeenCalledTimes(0);
  });

  it.each([null, "", "Primary", "CLASSICAL", 0, {}])(
    "a chain that is neither word (%j) is refused by a cache that holds both, never answered with a leaf of either",
    async (chain) => {
      const { cache, issue } = bothChains();

      const err = await expectVaultError(
        () => cache.contextFor("localhost", chain as unknown as CaChain),
        ErrorCode.INVALID_INPUT,
      );

      expect(err.message).toBe(NO_SUCH_CHAIN);
      expect(issue).toHaveBeenCalledTimes(0);
    },
  );

  it.each<[CaChain, CaChain, string]>([
    ["classical", "primary", "ml-dsa-65"],
    ["primary", "classical", "ec"],
  ])(
    "a TLS session of the %s chain is resumed on its own chain and not on the %s one, whose leaf the client is given",
    async (from, to, type) => {
      const { cache } = bothChains();
      const roots = [CA.rootPem, CLASSICAL.rootPem];
      const { session } = await handshake(cache.contextFor("127.0.0.1", from), roots);

      const own = await handshake(cache.contextFor("127.0.0.1", from), roots, { session });
      const other = await handshake(cache.contextFor("127.0.0.1", to), roots, { session });

      expect(own.reused).toBe(true);
      expect(other).toMatchObject({ reused: false, type });
    },
  );

  it("a key that is not the CA's is refused when the cache is built", async () => {
    const other = createCa({ permittedHosts: ["localhost"], validityDays: 1 });
    await expectVaultError(
      () => createLeafCache({ ca: { certPem: CA.certPem, keyPem: other.keyPem, hosts: HOSTS } }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
  });

  it("a classical key that is not the classical CA's is refused when the cache is built", async () => {
    await expectVaultError(
      () =>
        createLeafCache({
          ca: { certPem: CA.certPem, keyPem: CA.keyPem, hosts: HOSTS },
          classical: { certPem: CLASSICAL.certPem, keyPem: CA.keyPem },
        }),
      ErrorCode.CERT_PRIVATE_KEY_MISMATCH,
    );
  });
});
