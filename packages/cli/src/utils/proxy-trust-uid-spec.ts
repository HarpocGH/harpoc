import { MAX_TRUST_UID, MIN_TRUST_UID } from "./option-bounds.js";
import {
  parseSecretPatterns,
  parseSpecAgent,
  parseSpecParts,
  specRefusal,
} from "./spec-grammar.js";

/** One consumer whose uid a CONNECT without a token is admitted by, with the secret-name patterns it serves. */
export interface ProxyTrustUidSpec {
  agent: string;
  uid: number;
  secrets: string[];
}

/** What the host says of a uid: the daemon's own, the kernel's overflow uid and the ranges `/etc/subuid` assigns. */
export interface ProxyTrustUidHost {
  daemonUid: number;
  overflowUid: number;
  subuidRanges: ReadonlyArray<{ start: number; count: number }>;
}

const FLAG = "--proxy-trust-uid";
const KEYS = ["agent", "uid", "secrets"] as const;
const DECIMAL_UID = /^[1-9]\d*$/;

function parseUid(value: string, host: ProxyTrustUidHost): number {
  const uid = DECIMAL_UID.test(value) ? Number(value) : Number.NaN;
  if (!(uid >= MIN_TRUST_UID && uid <= MAX_TRUST_UID)) {
    throw specRefusal(
      FLAG,
      `uid ${JSON.stringify(value)} is not a uid (a whole number from ${String(MIN_TRUST_UID)} to ${String(MAX_TRUST_UID)})`,
    );
  }
  if (uid === host.daemonUid) throw specRefusal(FLAG, `uid ${String(uid)} is the daemon's own`);
  if (uid === host.overflowUid) {
    throw specRefusal(FLAG, `uid ${String(uid)} is the kernel's overflow uid`);
  }
  if (host.subuidRanges.some(({ start, count }) => uid >= start && uid < start + count)) {
    throw specRefusal(FLAG, `uid ${String(uid)} lies in a subordinate range of /etc/subuid`);
  }
  return uid;
}

function parseProxyTrustUidSpec(spec: string, host: ProxyTrustUidHost): ProxyTrustUidSpec {
  const values = parseSpecParts(FLAG, spec, KEYS, KEYS);
  const agent = parseSpecAgent(FLAG, values.get("agent") as string);
  const uid = parseUid(values.get("uid") as string, host);
  const secrets = parseSecretPatterns(FLAG, values.get("secrets") as string);
  return { agent, uid, secrets };
}

/**
 * Every `server start --proxy-trust-uid` value, in order: `agent=<name>,uid=<n>,secrets=<pattern>[+<pattern>…]`
 * in `--issue-token`'s grammar (`spec-grammar.ts`). The uid is decimal digits from `MIN_TRUST_UID`
 * to `MAX_TRUST_UID` without a leading zero, and none whose socket another account can own: not
 * the daemon's, not the kernel's overflow uid (the number it shows for a uid it cannot name) and
 * none of a subordinate range (its owner runs processes under it). One agent per uid, one uid per
 * agent. Every refusal is `INVALID_INPUT` naming the field; the host's facts are the caller's
 * reads, so nothing here reads a file.
 */
export function parseProxyTrustUidSpecs(
  specs: readonly string[],
  host: ProxyTrustUidHost,
): ProxyTrustUidSpec[] {
  const parsed = specs.map((spec) => parseProxyTrustUidSpec(spec, host));
  const uids = new Set<number>();
  const agents = new Set<string>();
  for (const { agent, uid } of parsed) {
    if (uids.has(uid)) {
      throw specRefusal(FLAG, `uid ${String(uid)} is named by two specs (one agent per uid)`);
    }
    if (agents.has(agent)) {
      throw specRefusal(
        FLAG,
        `agent ${JSON.stringify(agent)} is named by two specs (one trusted uid per agent)`,
      );
    }
    uids.add(uid);
    agents.add(agent);
  }
  return parsed;
}
