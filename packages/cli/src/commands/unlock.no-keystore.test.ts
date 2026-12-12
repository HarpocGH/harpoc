import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SESSION_FILE_NAME, type SessionFile } from "@harpoc/shared";

const { mockPromptPassword } = vi.hoisted(() => ({ mockPromptPassword: vi.fn() }));

vi.mock("../utils/prompt.js", () => ({ promptPassword: mockPromptPassword }));

// The engine `harpoc unlock` builds picks its protector through this mock: @harpoc/core links
// outside every node_modules, so vitest runs its built files itself.
vi.mock("../../../core/dist/session/session-key-protector.js", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("../../../core/dist/session/session-key-protector.js")>();
  return {
    ...actual,
    createSessionKeyProtector: (
      _platform?: NodeJS.Platform,
      env?: Record<string, string | undefined>,
    ) => actual.createSessionKeyProtector("linux", env ?? process.env, () => false),
  };
});

import { registerUnlockCommand } from "./unlock.js";
import { buildCli, spyCli, type CliSpies } from "../__fixtures__/cli-harness.js";
import { sealedVault } from "../__fixtures__/sealed-vault.js";

const PASSWORD = "unlock-no-keystore-pw-1";

let tempDir: string;
let vaultDir: string;
let spies: CliSpies;

function run(args: string[]): Promise<void> {
  return buildCli((program) => registerUnlockCommand(program), ["--vault-dir", vaultDir])(args);
}

function answer(...values: string[]): void {
  for (const value of values) mockPromptPassword.mockResolvedValueOnce(value);
}

const sessionPath = (): string => join(vaultDir, SESSION_FILE_NAME);

function storedProtection(): string {
  return (JSON.parse(readFileSync(sessionPath(), "utf8")) as SessionFile).key_protection;
}

beforeEach(() => {
  mockPromptPassword.mockReset();
  tempDir = join(tmpdir(), `harpoc-nk-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  vaultDir = join(tempDir, "vault");
  spies = spyCli();
});

afterEach(() => {
  vi.unstubAllEnvs();
  spies.restore();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("harpoc unlock on a host with no key store", () => {
  // The real 2 GiB Argon2id runs at the vault's init and at the unlock (vault-commands.test.ts).
  it("prints the no-key-store warning before its OK line", async () => {
    vi.stubEnv("HARPOC_SESSION_KEYSTORE", "");
    await sealedVault(vaultDir, PASSWORD);
    answer(PASSWORD);

    await run(["unlock"]);

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        'Warning: the session file was written with key_protection "none": no key store was found on this host',
      ],
      ["OK: Vault unlocked."],
    ]);
    expect(storedProtection()).toBe("none");
  }, 120_000);

  it("under HARPOC_SESSION_KEYSTORE=off it prints its OK line alone", async () => {
    vi.stubEnv("HARPOC_SESSION_KEYSTORE", "off");
    await sealedVault(vaultDir, PASSWORD);
    answer(PASSWORD);

    await run(["unlock"]);

    expect(spies.errorSpy.mock.calls).toEqual([["OK: Vault unlocked."]]);
  }, 120_000);
});
