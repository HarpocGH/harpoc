// Proxy
export { createEgressProxy } from "./proxy.js";
export type {
  EgressProxy,
  EgressProxyOptions,
  ProxyEngine,
  ProxyLimit,
  ProxyReported,
  ProxyServed,
} from "./proxy.js";
export { RefusalBudget } from "./refusal-budget.js";

// The peer's uid
export { clientSocketLine, createPeerUidLookup } from "./peer-uid.js";
export type { PeerUidLookup, TcpPair } from "./peer-uid.js";

// CONNECT mode
export { DEFAULT_LEAF_CACHE_SIZE, DEFAULT_LEAF_TTL_MS, createLeafCache } from "./ca.js";
export type {
  CaChain,
  LeafCache,
  LeafCacheOptions,
  LeafIssuer,
  ProxyCaOptions,
  ProxyClassicalOptions,
} from "./ca.js";
export { CONNECT_ESTABLISHED, parseConnectTarget } from "./connect.js";
export type { ConnectTargetParse } from "./connect.js";

// Blind tunnels
export {
  parsePassConnectDenyEntry,
  parsePassConnectEntry,
  passConnectAdmits,
  passConnectDeniedWhole,
  passConnectDenies,
  passConnectSpec,
} from "./pass-connect.js";
export type { PassConnectDenyEntry, PassConnectEntry, PassConnectSpec } from "./pass-connect.js";

// Placeholders
export { findPathPlaceholder, findPlaceholder, parsePlaceholder } from "./placeholder.js";
export type { Placeholder, PlaceholderMatch, PlaceholderScan, Placement } from "./placeholder.js";

// Credential swap
export { swapCredential } from "./swap.js";
export type { SwapRequest, SwapResult } from "./swap.js";

// Response redaction
export { REDACTION_MARKER, createRedactingTransform, redactBytes } from "./redact.js";
export type { RedactingTransform } from "./redact.js";
