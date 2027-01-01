import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { VaultEngine } from "@harpoc/core";
import { AuditEventType } from "@harpoc/shared";
import { expectAbsent, registerAgents, trailUnder } from "@harpoc/test-utils";

const { promptHidden } = vi.hoisted(() => ({ promptHidden: vi.fn<() => Promise<string>>() }));

vi.mock("../../utils/prompt.js", () => ({ promptHidden }));

import { createEngine, loadUnlockedEngine } from "../../utils/vault-loader.js";
import { registerSecretRotateCommand } from "./rotate.js";
import { registerSecretSetCommand } from "./set.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

/** Each row opens the vault five times, as the rows of `set.pending.test.ts` that ran past cli's 30 s on a loaded Windows leg do. */
const ROW_TIMEOUT_MS = 120_000;
const PASSWORD = "test-password-123";
const AGENT = "typist";
const STORED_VALUE = "stored-before-the-prompt-7d2f";
const TYPED_VALUE = "typed-at-the-prompt-51ab";

let vaultDir: string;
let spies: CliSpies;

/** The vault as another process opens it beside the command. */
async function beside<T>(act: (engine: VaultEngine) => T | Promise<T>): Promise<T> {
  const engine = await loadUnlockedEngine(vaultDir);
  try {
    return await act(engine);
  } finally {
    await engine.destroy();
  }
}

beforeAll(async () => {
  vaultDir = mkdtempSync(join(tmpdir(), "harpoc-ended-token-"));
  const setup = createEngine(vaultDir);
  try {
    await setup.initVault(PASSWORD);
    registerAgents(setup, AGENT);
  } finally {
    await setup.destroy();
  }
});

afterAll(() => {
  rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

beforeEach(() => {
  spies = spyCli();
});

afterEach(() => {
  spies.restore();
  promptHidden.mockReset();
});

const run = buildCli((program) => {
  const secret = program.command("secret");
  registerSecretSetCommand(secret);
  registerSecretRotateCommand(secret);
}, []);

/** A command that asks for a value, the secret it finds, the permissions its token needs there, and its rows. */
interface Case {
  command: (name: string) => string[];
  found: "active" | "pending" | undefined;
  eventType: AuditEventType;
  ahead: unknown[];
  done: (name: string) => string;
  made: [status: string, version: number];
}

const LISTED = [AuditEventType.VAULT_READ, true, undefined];

const CASES: [string, Case][] = [
  [
    "secret rotate",
    {
      command: (name) => ["secret", "rotate", `secret://${name}`],
      found: "active",
      eventType: AuditEventType.SECRET_ROTATE,
      ahead: [],
      done: (name) => `OK: Secret rotated (secret://${name})`,
      made: ["active", 2],
    },
  ],
  [
    "secret set of a new name",
    {
      command: (name) => ["secret", "set", name],
      found: undefined,
      eventType: AuditEventType.SECRET_CREATE,
      ahead: [LISTED],
      done: (name) => `OK: Secret '${name}' created (secret://${name})`,
      made: ["active", 1],
    },
  ],
  [
    "secret set of a pending secret",
    {
      command: (name) => ["secret", "set", name],
      found: "pending",
      eventType: AuditEventType.SECRET_CREATE,
      ahead: [LISTED],
      done: (name) => `OK: Secret '${name}' value set (secret://${name})`,
      made: ["active", 1],
    },
  ],
];

describe(
  "a --token revoked by another process while the command waits at its value prompt",
  { timeout: ROW_TIMEOUT_MS },
  () => {
    /** The secret the case finds, a token that may do what the command asks, and the trail so far. */
    async function arrange(
      name: string,
      { found }: Case,
    ): Promise<{ token: string; jti: string; rows: number }> {
      return beside(async (engine) => {
        if (found !== undefined) {
          await engine.createSecret({
            name,
            type: "api_key",
            ...(found === "active" ? { value: new TextEncoder().encode(STORED_VALUE) } : {}),
          });
          engine.grantPolicy(
            {
              secretId: await engine.resolveSecretId(`secret://${name}`),
              principalType: "agent",
              principalId: AGENT,
              permissions: ["list", "rotate"],
            },
            "test-admin",
          );
        }
        const token = engine.createToken(AGENT, ["create", "rotate"]);
        return {
          token,
          jti: engine.verifyToken(token).jti,
          rows: trailUnder(engine, AGENT).length,
        };
      });
    }

    /** The status and version of `name`'s secret. */
    const stateOf = (engine: VaultEngine, name: string): unknown =>
      engine
        .listSecrets()
        .filter((secret) => secret.name === name)
        .map(({ status, version }) => [status, version]);

    it.each(CASES)(
      "%s prints TOKEN_REVOKED, exits 1, stores nothing and leaves its one failed row",
      async (title, each) => {
        const name = `${title.replaceAll(" ", "-")}-ended`;
        const { token, jti, rows } = await arrange(name, each);
        const before = await beside((engine) => stateOf(engine, name));
        promptHidden.mockImplementation(async () => {
          await beside((engine) => engine.revokeToken(jti));
          return TYPED_VALUE;
        });

        await expect(
          run(["--vault-dir", vaultDir, ...each.command(name), "--token", token]),
        ).rejects.toThrow("process.exit");

        expect(promptHidden).toHaveBeenCalledTimes(1);
        expect(spies.exitSpy.mock.calls).toStrictEqual([[1]]);
        expectAbsent(spies.stderr(), TYPED_VALUE);
        expect(spies.stderr()).toBe("Error: [TOKEN_REVOKED] Token revoked");
        expect(spies.stdout()).toBe("");
        await beside(async (engine) => {
          expect(stateOf(engine, name)).toStrictEqual(before);
          const trail = trailUnder(engine, AGENT);
          expect(trail.slice(0, trail.length - rows)).toStrictEqual([
            [each.eventType, false, "TOKEN_REVOKED"],
            ...each.ahead,
          ]);
        });
      },
    );

    it.each(CASES)(
      "control: %s under a token that holds stores what was typed",
      async (title, each) => {
        const name = `${title.replaceAll(" ", "-")}-held`;
        const { token, rows } = await arrange(name, each);
        promptHidden.mockResolvedValue(TYPED_VALUE);

        await run(["--vault-dir", vaultDir, ...each.command(name), "--token", token]);

        expect(spies.exitSpy).toHaveBeenCalledTimes(0);
        expect(spies.stderr()).toBe(each.done(name));
        await beside(async (engine) => {
          expect(stateOf(engine, name)).toStrictEqual([each.made]);
          const value = Buffer.from(await engine.getSecretValue(`secret://${name}`));
          expect(value.equals(Buffer.from(TYPED_VALUE, "utf8"))).toBe(true);
          const trail = trailUnder(engine, AGENT);
          expect(trail.slice(0, trail.length - rows)).toStrictEqual([
            [each.eventType, true, undefined],
            ...each.ahead,
          ]);
        });
      },
    );
  },
);
