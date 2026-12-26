import { parseSpecAgent, parseSpecParts, specRefusal } from "./spec-grammar.js";

const FLAG = "--proxy-classical";
const KEYS = ["agent"] as const;

/**
 * The agents of every `server start --proxy-classical` value, in order: `agent=<name>` in
 * `--issue-token`'s grammar (`spec-grammar.ts`), one agent a spec and one spec an agent. Every
 * refusal is `INVALID_INPUT` naming the field.
 */
export function parseProxyClassicalSpecs(values: readonly string[]): string[] {
  const agents = new Set<string>();
  for (const spec of values) {
    const agent = parseSpecAgent(
      FLAG,
      parseSpecParts(FLAG, spec, KEYS, KEYS).get("agent") as string,
    );
    if (agents.has(agent)) {
      throw specRefusal(
        FLAG,
        `agent ${JSON.stringify(agent)} is named by two specs (one spec per agent)`,
      );
    }
    agents.add(agent);
  }
  return [...agents];
}
