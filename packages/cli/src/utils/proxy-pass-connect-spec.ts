import { parsePassConnectEntry } from "@harpoc/egress-proxy";
import type { PassConnectEntry, PassConnectSpec } from "@harpoc/egress-proxy";
import {
  MAX_PASS_RATE,
  MAX_PASS_TUNNELS,
  MIN_PASS_RATE,
  MIN_PASS_TUNNELS,
} from "./option-bounds.js";
import { parseSpecAgent, parseSpecParts, specRefusal } from "./spec-grammar.js";

const FLAG = "--proxy-pass-connect";
const KEYS = ["agent", "hosts", "tunnels", "rate"] as const;
const REQUIRED = ["agent", "hosts"] as const;
const DECIMAL = /^[1-9]\d*$/;
const LIMITS = {
  tunnels: { min: MIN_PASS_TUNNELS, max: MAX_PASS_TUNNELS, noun: "a number of tunnels", unit: "" },
  rate: { min: MIN_PASS_RATE, max: MAX_PASS_RATE, noun: "a rate", unit: " a minute" },
} as const;

function parseHosts(value: string): PassConnectEntry[] {
  return value.split("+").map((text) => {
    const entry = parsePassConnectEntry(text);
    if (entry === undefined) {
      throw specRefusal(
        FLAG,
        `hosts: ${JSON.stringify(text)} is not a host entry (a name, an address, *.<suffix> or *, with an optional :<port>)`,
      );
    }
    return entry;
  });
}

function parseLimit(key: keyof typeof LIMITS, value: string): number {
  const { min, max, noun, unit } = LIMITS[key];
  const limit = DECIMAL.test(value) ? Number(value) : Number.NaN;
  if (!(limit >= min && limit <= max)) {
    throw specRefusal(
      FLAG,
      `${key} ${JSON.stringify(value)} is not ${noun} (a whole number from ${String(min)} to ${String(max)}${unit})`,
    );
  }
  return limit;
}

function parseProxyPassConnectSpec(spec: string): PassConnectSpec {
  const values = parseSpecParts(FLAG, spec, KEYS, REQUIRED);
  const agent = parseSpecAgent(FLAG, values.get("agent") as string);
  const entries = parseHosts(values.get("hosts") as string);
  const tunnels = values.get("tunnels");
  const rate = values.get("rate");
  return {
    agent,
    entries,
    ...(tunnels === undefined ? {} : { tunnels: parseLimit("tunnels", tunnels) }),
    ...(rate === undefined ? {} : { rate: parseLimit("rate", rate) }),
  };
}

/**
 * Every `server start --proxy-pass-connect` value, in order:
 * `agent=<name>,hosts=<entry>[+<entry>…][,tunnels=<n>][,rate=<n>]` in `--issue-token`'s grammar
 * (`spec-grammar.ts`), each entry in the proxy's own grammar (`parsePassConnectEntry`), the one
 * grammar of an entry; `tunnels` and `rate` decimal digits without a leading zero within their
 * bounds (`option-bounds.ts`), never clamped, and left out where not given. One host list per
 * agent. Every refusal is `INVALID_INPUT` naming the field.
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
