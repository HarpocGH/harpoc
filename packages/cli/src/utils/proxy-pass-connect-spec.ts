import {
  parsePassConnectDenyEntry,
  parsePassConnectEntry,
  passConnectDeniedWhole,
} from "@harpoc/egress-proxy";
import type { PassConnectDenyEntry, PassConnectEntry, PassConnectSpec } from "@harpoc/egress-proxy";
import {
  MAX_PASS_RATE,
  MAX_PASS_TUNNELS,
  MIN_PASS_RATE,
  MIN_PASS_TUNNELS,
} from "./option-bounds.js";
import { SPEC_DECIMAL, parseSpecAgent, parseSpecParts, specRefusal } from "./spec-grammar.js";

const FLAG = "--proxy-pass-connect";
const KEYS = ["agent", "hosts", "deny", "tunnels", "rate", "pq"] as const;
const REQUIRED = ["agent", "hosts"] as const;
const NOT_AN_ENTRY = {
  hosts: "is not a host entry (a name, an address, *.<suffix> or *, with an optional :<port>)",
  deny: "is not a deny entry (a name or *.<suffix>, with an optional :<port>)",
} as const;
const LIMITS = {
  tunnels: { min: MIN_PASS_TUNNELS, max: MAX_PASS_TUNNELS, noun: "a number of tunnels", unit: "" },
  rate: { min: MIN_PASS_RATE, max: MAX_PASS_RATE, noun: "a rate", unit: " a minute" },
} as const;

interface Written<T> {
  text: string;
  entry: T;
}

function parseEntries<T>(
  key: keyof typeof NOT_AN_ENTRY,
  value: string,
  read: (text: string) => T | undefined,
): Written<T>[] {
  return value.split("+").map((text) => {
    const entry = read(text);
    if (entry === undefined) {
      throw specRefusal(FLAG, `${key}: ${JSON.stringify(text)} ${NOT_AN_ENTRY[key]}`);
    }
    return { text, entry };
  });
}

function assertHostsLeft(
  hosts: readonly Written<PassConnectEntry>[],
  deny: readonly Written<PassConnectDenyEntry>[],
): void {
  for (const host of hosts) {
    const covering = deny.find(({ entry }) => passConnectDeniedWhole(host.entry, [entry]));
    if (covering !== undefined) {
      throw specRefusal(
        FLAG,
        `hosts: ${JSON.stringify(host.text)} admits nothing: deny ${JSON.stringify(covering.text)} covers it`,
      );
    }
  }
}

function parseLimit(key: keyof typeof LIMITS, value: string): number {
  const { min, max, noun, unit } = LIMITS[key];
  const limit = SPEC_DECIMAL.test(value) ? Number(value) : Number.NaN;
  if (!(limit >= min && limit <= max)) {
    throw specRefusal(
      FLAG,
      `${key} ${JSON.stringify(value)} is not ${noun} (a whole number from ${String(min)} to ${String(max)}${unit})`,
    );
  }
  return limit;
}

function parsePq(value: string): "require" {
  if (value !== "require") {
    throw specRefusal(
      FLAG,
      `pq ${JSON.stringify(value)} is not a key-exchange requirement (its one value is require)`,
    );
  }
  return value;
}

function parseProxyPassConnectSpec(spec: string): PassConnectSpec {
  const values = parseSpecParts(FLAG, spec, KEYS, REQUIRED);
  const agent = parseSpecAgent(FLAG, values.get("agent") as string);
  const hosts = parseEntries("hosts", values.get("hosts") as string, parsePassConnectEntry);
  const denyValue = values.get("deny");
  const deny =
    denyValue === undefined
      ? undefined
      : parseEntries("deny", denyValue, parsePassConnectDenyEntry);
  assertHostsLeft(hosts, deny ?? []);
  const tunnels = values.get("tunnels");
  const rate = values.get("rate");
  const pq = values.get("pq");
  return {
    agent,
    entries: hosts.map(({ entry }) => entry),
    ...(deny === undefined ? {} : { deny: deny.map(({ entry }) => entry) }),
    ...(tunnels === undefined ? {} : { tunnels: parseLimit("tunnels", tunnels) }),
    ...(rate === undefined ? {} : { rate: parseLimit("rate", rate) }),
    ...(pq === undefined ? {} : { pq: parsePq(pq) }),
  };
}

/**
 * Every `server start --proxy-pass-connect` value, in order:
 * `agent=<name>,hosts=<entry>[+<entry>…][,deny=<entry>[+<entry>…]][,tunnels=<n>][,rate=<n>][,pq=require]`
 * in `--issue-token`'s grammar (`spec-grammar.ts`), each entry in the proxy's own grammar
 * (`parsePassConnectEntry`, `parsePassConnectDenyEntry`), the one grammar of an entry, and no
 * `hosts` entry that `deny` leaves nothing of; `tunnels` and `rate` decimal digits without a
 * leading zero within their bounds (`option-bounds.ts`), never clamped; `pq` `require` alone;
 * `deny`, `tunnels`, `rate` and `pq` left out where not given. One host list per agent. Every
 * refusal is `INVALID_INPUT` naming the field.
 */
export function parseProxyPassConnectSpecs(specs: readonly string[]): PassConnectSpec[] {
  const parsed = specs.map(parseProxyPassConnectSpec);
  const agents = new Set<string>();
  for (const { agent } of parsed) {
    if (agents.has(agent)) {
      throw specRefusal(
        FLAG,
        `agent ${JSON.stringify(agent)} is named by two specs (one host list per agent)`,
      );
    }
    agents.add(agent);
  }
  return parsed;
}
