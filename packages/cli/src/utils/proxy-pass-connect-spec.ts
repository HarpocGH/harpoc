import { parsePassConnectEntry } from "@harpoc/egress-proxy";
import type { PassConnectEntry, PassConnectSpec } from "@harpoc/egress-proxy";
import { parseSpecAgent, parseSpecParts, specRefusal } from "./spec-grammar.js";

const FLAG = "--proxy-pass-connect";
const KEYS = ["agent", "hosts"] as const;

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

function parseProxyPassConnectSpec(spec: string): PassConnectSpec {
  const values = parseSpecParts(FLAG, spec, KEYS, KEYS);
  const agent = parseSpecAgent(FLAG, values.get("agent") as string);
  return { agent, entries: parseHosts(values.get("hosts") as string) };
}

/**
 * Every `server start --proxy-pass-connect` value, in order: `agent=<name>,hosts=<entry>[+<entry>…]`
 * in `--issue-token`'s grammar (`spec-grammar.ts`), each entry in the proxy's own grammar
 * (`parsePassConnectEntry`), the one grammar of an entry. One host list per agent. Every refusal is
 * `INVALID_INPUT` naming the field.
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
