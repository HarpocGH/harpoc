import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { Agent, SetAgentPermissionsResult } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";

const { mockEngine, mockPromptConfirm } = vi.hoisted(() => ({
  mockEngine: {
    registerAgent: vi.fn(),
    getAgent: vi.fn(),
    listAgents: vi.fn(),
    updateAgent: vi.fn(),
    deactivateAgent: vi.fn(),
    activateAgent: vi.fn(),
    deleteAgent: vi.fn(),
    setAgentPermissions: vi.fn(),
    verifyToken: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockPromptConfirm: vi.fn(),
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  resolveSecretId: vi.fn().mockResolvedValue("sid-1"),
}));
vi.mock("../../utils/prompt.js", () => ({ promptConfirm: mockPromptConfirm }));

import { loadUnlockedEngine, resolveSecretId } from "../../utils/vault-loader.js";
import { registerAgentRegisterCommand } from "./register.js";
import { registerAgentListCommand } from "./list.js";
import { registerAgentShowCommand } from "./show.js";
import { registerAgentUpdateCommand } from "./update.js";
import { registerAgentDeactivateCommand } from "./deactivate.js";
import { registerAgentActivateCommand } from "./activate.js";
import { registerAgentDeleteCommand } from "./delete.js";
import { registerAgentPermissionsCommand } from "./permissions.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const AGENT: Agent = {
  id: "01960000-0000-7000-8000-000000000001",
  name: "bot",
  description: "a bot",
  owner: "ops",
  status: "active",
  created_at: 1_700_000_000_000,
  updated_at: 1_700_000_100_000,
  deactivated_at: null,
  last_active_at: null,
  active_tokens: 2,
  grants: 3,
};

const POLICY = {
  id: "pol-1",
  secret_id: "sid-1",
  principal_type: "agent" as const,
  principal_id: "bot",
  permissions: ["read", "use"] as const,
  created_at: 1_700_000_000_000,
  expires_at: null,
  created_by: "cli-user",
};

function result(overrides: Partial<SetAgentPermissionsResult> = {}): SetAgentPermissionsResult {
  return {
    policy: POLICY as unknown as SetAgentPermissionsResult["policy"],
    gated_before: true,
    gated_after: true,
    ...overrides,
  };
}

const run = buildCli(
  (program) => {
    const agent = program.command("agent");
    registerAgentRegisterCommand(agent);
    registerAgentListCommand(agent);
    registerAgentShowCommand(agent);
    registerAgentUpdateCommand(agent);
    registerAgentDeactivateCommand(agent);
    registerAgentActivateCommand(agent);
    registerAgentDeleteCommand(agent);
    registerAgentPermissionsCommand(agent);
  },
  ["agent"],
);

describe("harpoc agent group", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();

    mockEngine.registerAgent.mockReturnValue(AGENT);
    mockEngine.getAgent.mockReturnValue(AGENT);
    mockEngine.listAgents.mockReturnValue([AGENT]);
    mockEngine.updateAgent.mockReturnValue(AGENT);
    mockEngine.deactivateAgent.mockReturnValue({ revoked_tokens: 3 });
    mockEngine.activateAgent.mockReturnValue(AGENT);
    mockEngine.deleteAgent.mockReturnValue({ revoked_tokens: 2, removed_grants: 3 });
    mockEngine.setAgentPermissions.mockReturnValue(result());
    mockPromptConfirm.mockResolvedValue(true);

    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  describe("agent register", () => {
    it("passes the name and both metadata flags to registerAgent", async () => {
      await run(["register", "bot", "--description", "a bot", "--owner", "ops"]);
      expect(mockEngine.registerAgent).toHaveBeenCalledWith(
        { name: "bot", description: "a bot", owner: "ops" },
        undefined,
      );
    });

    it("omits absent metadata rather than inventing it", async () => {
      await run(["register", "bot"]);
      expect(mockEngine.registerAgent).toHaveBeenCalledWith(
        { name: "bot", description: undefined, owner: undefined },
        undefined,
      );
    });

    it("prints the record and a success line by default", async () => {
      await run(["register", "bot"]);
      expect(spies.stdout()).toContain("bot");
      expect(spies.stdout()).toContain("active");
      expect(spies.stderr()).toContain("OK: Agent registered.");
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["register", "bot", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify(AGENT, null, 2));
    });
  });

  describe("agent list", () => {
    it("lists active agents by default", async () => {
      await run(["list"]);
      expect(mockEngine.listAgents).toHaveBeenCalledWith("active", undefined);
    });

    it("lists every agent under --all", async () => {
      await run(["list", "--all"]);
      expect(mockEngine.listAgents).toHaveBeenCalledWith("all", undefined);
    });

    it("prints the documented table columns", async () => {
      await run(["list"]);
      const out = spies.stdout();
      for (const column of ["Name", "Status", "Owner", "Last active", "Tokens", "Grants"]) {
        expect(out).toContain(column);
      }
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["list", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify([AGENT], null, 2));
    });
  });

  describe("agent show", () => {
    it("reads the named agent", async () => {
      await run(["show", "bot"]);
      expect(mockEngine.getAgent).toHaveBeenCalledWith("bot", undefined);
    });

    it("prints every Agent field", async () => {
      await run(["show", "bot"]);
      const out = spies.stdout();
      expect(out).toContain(AGENT.id);
      expect(out).toContain("Active tokens");
      expect(out).toContain("Grants");
      expect(out).toContain("Last active");
      expect(out).toContain("Deactivated");
      // Nulls render as the table's "-" convention, never "null".
      expect(out).not.toContain("null");
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["show", "bot", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify(AGENT, null, 2));
    });
  });

  describe("agent update", () => {
    it("merges an omitted field from the stored agent", async () => {
      await run(["update", "bot", "--owner", "new-owner"]);
      expect(mockEngine.getAgent).toHaveBeenCalledWith("bot", undefined);
      expect(mockEngine.updateAgent).toHaveBeenCalledWith(
        "bot",
        { description: "a bot", owner: "new-owner" },
        undefined,
      );
    });

    it("clears the description with --clear-description while keeping the owner", async () => {
      await run(["update", "bot", "--clear-description"]);
      expect(mockEngine.updateAgent).toHaveBeenCalledWith(
        "bot",
        { description: undefined, owner: "ops" },
        undefined,
      );
    });

    it("clears the owner with --clear-owner while keeping the description", async () => {
      await run(["update", "bot", "--clear-owner"]);
      expect(mockEngine.updateAgent).toHaveBeenCalledWith(
        "bot",
        { description: "a bot", owner: undefined },
        undefined,
      );
    });

    it("carries a stored null through as undefined, not null", async () => {
      mockEngine.getAgent.mockReturnValue({ ...AGENT, description: null, owner: null });
      await run(["update", "bot", "--owner", "ops"]);
      expect(mockEngine.updateAgent).toHaveBeenCalledWith(
        "bot",
        { description: undefined, owner: "ops" },
        undefined,
      );
    });

    it("refuses with no flag at all, before reading the agent", async () => {
      await expect(run(["update", "bot"])).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("Nothing to update");
      expect(mockEngine.getAgent).toHaveBeenCalledTimes(0);
      expect(mockEngine.updateAgent).toHaveBeenCalledTimes(0);
    });

    it("refuses --description together with --clear-description", async () => {
      await expect(
        run(["update", "bot", "--description", "a bot", "--clear-description"]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain(
        "--description and --clear-description are mutually exclusive",
      );
      expect(mockEngine.getAgent).toHaveBeenCalledTimes(0);
      expect(mockEngine.updateAgent).toHaveBeenCalledTimes(0);
    });

    it("refuses --owner together with --clear-owner", async () => {
      await expect(run(["update", "bot", "--owner", "ops", "--clear-owner"])).rejects.toThrow(
        "process.exit",
      );
      expect(spies.stderr()).toContain("--owner and --clear-owner are mutually exclusive");
      expect(mockEngine.getAgent).toHaveBeenCalledTimes(0);
      expect(mockEngine.updateAgent).toHaveBeenCalledTimes(0);
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["update", "bot", "--owner", "ops", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify(AGENT, null, 2));
    });

    it.each([
      {
        label: "--description with --clear-description",
        flags: ["--description", "a bot", "--clear-description"],
        message: "--description and --clear-description are mutually exclusive",
      },
      {
        label: "--owner with --clear-owner",
        flags: ["--owner", "ops", "--clear-owner"],
        message: "--owner and --clear-owner are mutually exclusive",
      },
      {
        label: "no flag at all",
        flags: [],
        message:
          "Nothing to update. Pass --description, --owner, --clear-description or --clear-owner.",
      },
    ])(
      "refuses $label as an INVALID_INPUT envelope under --json, its message unchanged",
      async ({ flags, message }) => {
        await expect(run(["update", "bot", ...flags, "--json"])).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [JSON.stringify({ error: "INVALID_INPUT", message })],
        ]);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(mockEngine.getAgent).toHaveBeenCalledTimes(0);
        expect(mockEngine.updateAgent).toHaveBeenCalledTimes(0);
      },
    );

    it("a locked vault reports VAULT_LOCKED before the flag refusal", async () => {
      vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());
      try {
        await expect(
          run(["update", "bot", "--description", "a bot", "--clear-description", "--json"]),
        ).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [JSON.stringify({ error: "VAULT_LOCKED", message: "Vault is locked" })],
        ]);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
      } finally {
        vi.mocked(loadUnlockedEngine).mockReset();
        vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
      }
    });

    it("a bad token reports its refusal before the flag refusal", async () => {
      mockEngine.verifyToken.mockImplementation(() => {
        throw new VaultError(ErrorCode.INVALID_TOKEN, "Invalid token");
      });
      try {
        await expect(
          run([
            "update",
            "bot",
            "--description",
            "a bot",
            "--clear-description",
            "--token",
            "jwt-value",
            "--json",
          ]),
        ).rejects.toThrow("process.exit");
        expect(spies.errorSpy.mock.calls).toEqual([
          [JSON.stringify({ error: "INVALID_TOKEN", message: "Invalid token" })],
        ]);
        expect(spies.exitSpy.mock.calls).toEqual([[1]]);
        expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
        expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
      } finally {
        mockEngine.verifyToken.mockReset();
      }
    });
  });

  describe("agent deactivate", () => {
    it("deactivates and reports the revoked-token count", async () => {
      await run(["deactivate", "bot"]);
      expect(mockEngine.deactivateAgent).toHaveBeenCalledWith("bot", undefined);
      expect(spies.stderr()).toContain("OK: Agent deactivated (bot); 3 token(s) revoked");
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["deactivate", "bot", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify({ revoked_tokens: 3 }, null, 2));
    });
  });

  describe("agent activate", () => {
    it("activates the agent", async () => {
      await run(["activate", "bot"]);
      expect(mockEngine.activateAgent).toHaveBeenCalledWith("bot", undefined);
      expect(spies.stderr()).toContain("OK: Agent activated (bot)");
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["activate", "bot", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify(AGENT, null, 2));
    });
  });

  describe("agent delete", () => {
    it("names the counts it will revoke and remove in the confirmation", async () => {
      await run(["delete", "bot"]);
      expect(mockEngine.getAgent).toHaveBeenCalledWith("bot", undefined);
      expect(mockPromptConfirm).toHaveBeenCalledWith(
        "Delete agent bot? This revokes 2 live token(s) and removes 3 grant(s).",
      );
      expect(mockEngine.deleteAgent).toHaveBeenCalledWith("bot", undefined);
    });

    it("aborts on a declined confirmation without calling the engine", async () => {
      mockPromptConfirm.mockResolvedValue(false);
      await run(["delete", "bot"]);
      expect(spies.stderr()).toContain("Aborted.");
      expect(mockEngine.deleteAgent).toHaveBeenCalledTimes(0);
    });

    it("skips the prompt under --confirm", async () => {
      await run(["delete", "bot", "--confirm"]);
      expect(mockPromptConfirm).toHaveBeenCalledTimes(0);
      expect(mockEngine.deleteAgent).toHaveBeenCalledWith("bot", undefined);
      expect(spies.stderr()).toContain(
        "OK: Agent deleted (bot); 2 token(s) revoked, 3 grant(s) removed",
      );
    });

    it("surfaces an engine refusal before the prompt", async () => {
      mockEngine.getAgent.mockImplementation(() => {
        throw VaultError.agentNotFound("bot");
      });
      await expect(run(["delete", "bot"])).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("[AGENT_NOT_FOUND]");
      expect(mockPromptConfirm).toHaveBeenCalledTimes(0);
      expect(mockEngine.deleteAgent).toHaveBeenCalledTimes(0);
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["delete", "bot", "--confirm", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(
        JSON.stringify({ revoked_tokens: 2, removed_grants: 3 }, null, 2),
      );
    });
  });

  describe("agent permissions", () => {
    it("writes the named cell", async () => {
      await run(["permissions", "bot", "secret://k", "--permissions", "read,use"]);
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledWith(
        "bot",
        "sid-1",
        ["read", "use"],
        undefined,
        "cli-user",
        undefined,
      );
    });

    it("clears the cell with --clear", async () => {
      await run(["permissions", "bot", "secret://k", "--clear"]);
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledWith(
        "bot",
        "sid-1",
        [],
        undefined,
        "cli-user",
        undefined,
      );
    });

    it("refuses --permissions together with --clear", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "use", "--clear"]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("--permissions and --clear are mutually exclusive");
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("refuses neither flag", async () => {
      await expect(run(["permissions", "bot", "secret://k"])).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("one of --permissions or --clear is required");
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("refuses --expires together with --clear", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--clear", "--expires", "60"]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("--expires cannot be combined with --clear");
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("refuses an unknown permission before the engine", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "sudo"]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain('Invalid permission: "sudo"');
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("maps --expires minutes onto an absolute timestamp", async () => {
      const before = Date.now();
      await run(["permissions", "bot", "secret://k", "--permissions", "use", "--expires", "60"]);
      const after = Date.now();
      const call = mockEngine.setAgentPermissions.mock.calls[0] as unknown[];
      const expiresAt = call[3] as number;
      expect(expiresAt).toBeGreaterThanOrEqual(before + 60 * 60 * 1000);
      expect(expiresAt).toBeLessThanOrEqual(after + 60 * 60 * 1000);
    });

    it("refuses a non-positive --expires", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "use", "--expires", "0"]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("--expires must be a positive number of minutes");
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("refuses a non-integer --expires as an INVALID_INPUT envelope under --json", async () => {
      await expect(
        run([
          "permissions",
          "bot",
          "secret://k",
          "--permissions",
          "use",
          "--expires",
          "5abc",
          "--json",
        ]),
      ).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "--expires must be a positive number of minutes",
      });
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("--expires is parsed before the vault opens: a typo on a locked vault reports INVALID_INPUT", async () => {
      vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(
        new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"),
      );
      try {
        await expect(
          run([
            "permissions",
            "bot",
            "secret://k",
            "--permissions",
            "read",
            "--expires",
            "5abc",
            "--json",
          ]),
        ).rejects.toThrow("process.exit");
        expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
          error: "INVALID_INPUT",
          message: "--expires must be a positive number of minutes",
        });
        expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      } finally {
        vi.mocked(loadUnlockedEngine).mockReset();
        vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
      }
    });

    it("--expires past the latest time a date can hold is refused before the vault opens, naming the flag", async () => {
      await expect(
        run([
          "permissions",
          "bot",
          "secret://k",
          "--permissions",
          "use",
          "--expires",
          "144000000000",
          "--json",
        ]),
      ).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "--expires reaches past the latest time a date can hold (275760-09-13)",
      });
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("refuses an empty --expires instead of writing a grant with no expiry", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "use", "--expires", ""]),
      ).rejects.toThrow("process.exit");
      expect(spies.stderr()).toContain("--expires must be a positive number of minutes");
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("--permissions with --clear is refused as an INVALID_INPUT envelope under --json", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "use", "--clear", "--json"]),
      ).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "--permissions and --clear are mutually exclusive",
      });
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("neither --permissions nor --clear is refused as an INVALID_INPUT envelope under --json", async () => {
      await expect(run(["permissions", "bot", "secret://k", "--json"])).rejects.toThrow(
        "process.exit",
      );
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "one of --permissions or --clear is required (an empty cell is never written)",
      });
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("--expires with --clear is refused as an INVALID_INPUT envelope under --json", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--clear", "--expires", "5", "--json"]),
      ).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message: "--expires cannot be combined with --clear",
      });
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("an unknown permission is refused as an INVALID_INPUT envelope under --json", async () => {
      await expect(
        run(["permissions", "bot", "secret://k", "--permissions", "bogus", "--json"]),
      ).rejects.toThrow("process.exit");
      expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
        error: "INVALID_INPUT",
        message:
          'Invalid permission: "bogus". Valid: list, read, use, create, rotate, revoke, admin',
      });
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("--permissions with --clear is refused before --expires, the permission names and resolveSecretId", async () => {
      await expect(
        run([
          "permissions",
          "bot",
          "secret://k",
          "--permissions",
          "bogus",
          "--clear",
          "--expires",
          "5",
          "--json",
        ]),
      ).rejects.toThrow("process.exit");
      expect(spies.errorSpy.mock.calls).toEqual([
        [
          JSON.stringify({
            error: "INVALID_INPUT",
            message: "--permissions and --clear are mutually exclusive",
          }),
        ],
      ]);
      expect(resolveSecretId).toHaveBeenCalledTimes(0);
      expect(mockEngine.setAgentPermissions).toHaveBeenCalledTimes(0);
    });

    it("prints the note when the secret receives its first grant", async () => {
      mockEngine.setAgentPermissions.mockReturnValue(
        result({ gated_before: false, gated_after: true }),
      );
      await run(["permissions", "bot", "secret://k", "--permissions", "use"]);
      expect(spies.stderr()).toContain(
        "Note: secret://k received its first grant — until now no agent or tool token could reach it.",
      );
    });

    it("prints the note when the secret loses its last grant", async () => {
      mockEngine.setAgentPermissions.mockReturnValue(
        result({ policy: null, gated_before: true, gated_after: false }),
      );
      await run(["permissions", "bot", "secret://k", "--clear"]);
      expect(spies.stderr()).toContain(
        "Note: secret://k has no grants left — no agent or tool token can reach it until one is written.",
      );
    });

    it("prints no gating note when the gate did not flip", async () => {
      await run(["permissions", "bot", "secret://k", "--permissions", "use"]);
      expect(spies.stderr()).not.toContain("Note:");
    });

    it("names the cell in the human output", async () => {
      await run(["permissions", "bot", "secret://k", "--permissions", "read,use"]);
      const out = spies.stdout();
      expect(out).toContain("bot");
      expect(out).toContain("secret://k");
      expect(out).toContain("read, use");
    });

    it("prints the engine return verbatim under --json", async () => {
      await run(["permissions", "bot", "secret://k", "--permissions", "use", "--json"]);
      expect(spies.logSpy).toHaveBeenCalledWith(JSON.stringify(result(), null, 2));
    });
  });
});
