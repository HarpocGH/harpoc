import { createSecureContext } from "node:tls";
import type { SecureContext, SecureContextOptions } from "node:tls";
import { caSigner, hostPermitted as constraintsPermit, issueLeaf } from "@harpoc/cert-manager";
import type { CaSigner, LeafCertificate, LeafOptions } from "@harpoc/cert-manager";
import {
  PQ_TLS_GROUPS,
  PQ_TLS_MIN_VERSION,
  VaultError,
  keyClassOf,
  publicKeyDescriptorOf,
} from "@harpoc/shared";

/** The CA the CONNECT mode terminates TLS with: `secret://harpoc-ca` as the daemon loaded it. */
export interface ProxyCaOptions {
  /** The CA that signs the leaves — the constrained intermediate under the trusted root; served after every leaf. */
  certPem: string;
  /** Its private key (the root's was discarded at creation). */
  keyPem: string | Buffer;
  /**
   * The hosts a CONNECT may name — DNS names and IP literals (`harpoc proxy ca init
   * --name-constraints`); they bound the set under every CA, the unconstrained
   * fallback's included (`--unconstrained` drops only the certificates'
   * nameConstraints extension).
   */
  hosts: readonly string[];
  /** A leaf's validity; `DEFAULT_LEAF_TTL_MS` by default. */
  leafTtlMs?: number;
  /** The leaves kept, both chains' together; `DEFAULT_LEAF_CACHE_SIZE` by default. */
  leafCacheSize?: number;
}

/** The chain an intercepted tunnel presents: `ca`'s, or the classical CA's. */
export type CaChain = "primary" | "classical";

/** The classical consumers and their CA, `secret://harpoc-ca-classical` as the daemon loaded it, beside an ML-DSA-65 `ca` and for its hosts. */
export interface ProxyClassicalOptions {
  /** The agents served the classical chain; every other principal, a `tool` or `user` of an agent's name among them, is served `ca`'s. */
  agents: readonly string[];
  /** Without one the classical CA has expired: its agents' CONNECTs to `ca`'s hosts answer 501, or under a `passConnect` spec of their own are served as without a CA. */
  chain?: { certPem: string; keyPem: string | Buffer };
  /** The label of the CA's key, recorded where there is no `chain` to read it from. */
  keyAlgorithm: string;
}

export const DEFAULT_LEAF_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const DEFAULT_LEAF_CACHE_SIZE = 256;

/** cert-manager's `issueLeaf` — the seam the cache suite records. */
export type LeafIssuer = (ca: CaSigner, options: LeafOptions) => LeafCertificate;

export interface LeafCacheOptions {
  ca: ProxyCaOptions;
  classical?: ProxyClassicalOptions["chain"];
  issue?: LeafIssuer;
}

export interface LeafCache {
  /** The label of each chain's CA key (`ML-DSA-65`, `EC P-384`, `EC P-256`); its leaves' keys are of the same type. */
  readonly keyAlgorithms: { readonly primary: string; readonly classical?: string };
  /** The TLS context presenting `host`'s leaf on `chain`, the primary one by default: issued on first use, re-issued past half its validity. A chain the cache does not hold, and a value that names none, is refused `INVALID_INPUT`. */
  contextFor(host: string, chain?: CaChain): SecureContext;
  /** The host of each leaf held, least recently used first: one held on both chains stands twice. */
  hosts(): string[];
  clear(): void;
}

interface Held {
  host: string;
  context: SecureContext;
  issuedAtMs: number;
  renewAtMs: number;
}

interface Chain {
  signer: CaSigner;
  tls: Pick<SecureContextOptions, "ecdhCurve" | "minVersion">;
}

function loadChain(material: { certPem: string; keyPem: string | Buffer }): Chain {
  const signer = caSigner({ certPem: material.certPem, keyPem: material.keyPem });
  const postQuantum = keyClassOf(publicKeyDescriptorOf(signer.key)) === "post-quantum";
  return {
    signer,
    tls: postQuantum ? { ecdhCurve: PQ_TLS_GROUPS, minVersion: PQ_TLS_MIN_VERSION } : {},
  };
}

/** `INVALID_INPUT` for a classical chain without a primary CA to stand beside, and for agents that are none or name one twice; the primary's algorithm is judged once its key is read (`assertClassicalPrimary`). */
export function assertClassicalAgents(
  classical: ProxyClassicalOptions,
  ca: ProxyCaOptions | undefined,
): void {
  if (ca === undefined) {
    throw VaultError.invalidInput(
      "Egress proxy: classical agents need a proxy CA, and none is given",
    );
  }
  if (classical.agents.length === 0) {
    throw VaultError.invalidInput("Egress proxy: the classical chain names no agent");
  }
  const agents = new Set<string>();
  for (const agent of classical.agents) {
    if (agents.has(agent)) {
      throw VaultError.invalidInput(
        `Egress proxy: agent ${JSON.stringify(agent)} is named twice for the classical chain`,
      );
    }
    agents.add(agent);
  }
}

const CLASSICAL_PRIMARY_ALGORITHM = "ML-DSA-65";
const CLASSICAL_ALGORITHM = "EC P-384";

export function assertClassicalPrimary(keyAlgorithm: string): void {
  if (keyAlgorithm === CLASSICAL_PRIMARY_ALGORITHM) return;
  throw VaultError.invalidInput(
    `Egress proxy: a classical chain stands beside an ${CLASSICAL_PRIMARY_ALGORITHM} CA alone, not beside one on ${keyAlgorithm}`,
  );
}

/** `INVALID_INPUT` for a classical chain on another key than EC P-384 and for one that ends after its primary, which it would outlive. */
function assertClassicalChain(primary: CaSigner, classical: CaSigner): void {
  if (classical.keyAlgorithm !== CLASSICAL_ALGORITHM) {
    throw VaultError.invalidInput(
      `Egress proxy: a classical chain is an ${CLASSICAL_ALGORITHM} CA's, not one's on ${classical.keyAlgorithm}`,
    );
  }
  if (classical.notAfter.getTime() > primary.notAfter.getTime()) {
    throw VaultError.invalidInput(
      "Egress proxy: the classical CA ends after the CA it stands beside",
    );
  }
}

/**
 * Per-host leaves under the proxy's CAs, each parsed once into a signer (the CA
 * key as a `KeyObject`), kept by chain and host: a leaf of one chain never
 * answers for the other. A context on a post-quantum CA's leaf admits TLS 1.3
 * and the hybrid groups alone; the options stand in the context because a TLS
 * socket ignores them beside a `secureContext`. A leaf's key and certificate
 * go into a `SecureContext` at once and the PEM strings are dropped — a string
 * cannot be zero-filled, so eviction releases the context and nothing more. A
 * leaf is re-issued once half its validity has passed, or when the clock went
 * back past its issue time, so a client never sees one close to its expiry.
 */
export function createLeafCache(options: LeafCacheOptions): LeafCache {
  const { ca } = options;
  const issue = options.issue ?? issueLeaf;
  const ttlMs = ca.leafTtlMs ?? DEFAULT_LEAF_TTL_MS;
  const capacity = ca.leafCacheSize ?? DEFAULT_LEAF_CACHE_SIZE;
  const primary = loadChain(ca);
  const classical = options.classical === undefined ? undefined : loadChain(options.classical);
  const chains = new Map<unknown, Chain>([["primary", primary]]);
  if (classical !== undefined) {
    assertClassicalChain(primary.signer, classical.signer);
    chains.set("classical", classical);
  }
  const held = new Map<string, Held>();

  return {
    keyAlgorithms: {
      primary: primary.signer.keyAlgorithm,
      ...(classical === undefined ? {} : { classical: classical.signer.keyAlgorithm }),
    },
    contextFor(host: string, chain: CaChain = "primary"): SecureContext {
      const from = chains.get(chain);
      if (from === undefined) {
        throw VaultError.invalidInput("Egress proxy: the leaf cache holds no chain of that name");
      }
      const { signer, tls } = from;
      const name = host.toLowerCase();
      const key = `${chain} ${name}`;
      const nowMs = Date.now();
      const current = held.get(key);
      held.delete(key);
      if (current !== undefined && nowMs >= current.issuedAtMs && nowMs < current.renewAtMs) {
        held.set(key, current);
        return current.context;
      }
      const leaf = issue(signer, { host: name, validityMs: ttlMs, now: new Date(nowMs) });
      // The chain a client builds to the root it trusts: the leaf, then the signing CA.
      const cert = `${leaf.certPem.trimEnd()}\n${signer.certPem.trimEnd()}\n`;
      const context = createSecureContext({ key: leaf.keyPem, cert, ...tls });
      const renewAtMs = Math.min(nowMs + ttlMs / 2, leaf.notAfter.getTime());
      held.set(key, { host: name, context, issuedAtMs: nowMs, renewAtMs });
      while (held.size > capacity) held.delete(held.keys().next().value as string);
      return context;
    },
    hosts: () => [...held.values()].map((leaf) => leaf.host),
    clear: () => held.clear(),
  };
}

/**
 * Whether a CONNECT to `host` may be answered — the stored hosts under the rule
 * the name constraints encode (cert-manager's `hostPermitted`, RFC 5280
 * § 4.2.1.10: a DNS entry permits itself and every subdomain, an IP entry that
 * address, a DNS entry never an IP literal nor the reverse, case-insensitive),
 * whether or not the CA's certificates carry the extension. `host`
 * is the CONNECT line's, brackets stripped.
 */
export function hostPermitted(ca: Pick<ProxyCaOptions, "hosts">, host: string): boolean {
  return constraintsPermit(ca.hosts, host);
}
