import { ErrorCode, VaultError } from "@harpoc/shared";

/**
 * Register the agent identities a suite mints tokens or grants for — the v1.4
 * registration gate refuses an unregistered agent-typed principal. A name that
 * is already registered is accepted; any other refusal propagates.
 */
export function registerAgents(
  engine: { registerAgent(input: { name: string }): unknown },
  ...names: string[]
): void {
  for (const name of names) {
    try {
      engine.registerAgent({ name });
    } catch (err) {
      if (!(err instanceof VaultError) || err.code !== ErrorCode.AGENT_EXISTS) throw err;
    }
  }
}
