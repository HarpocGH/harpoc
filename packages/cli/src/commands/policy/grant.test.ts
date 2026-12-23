import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    grantPolicy: vi.fn().mockReturnValue({
      id: "policy-1",
      principal_type: "agent",
      principal_id: "agent-1",
      permissions: ["read"],
      expires_at: null,
    }),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  resolveSecretId: vi.fn().mockResolvedValue("secret-id-1"),
}));

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditEventType, ErrorCode, VaultError } from "@harpoc/shared";
import { loadUnlockedEngine, resolveSecretId } from "../../utils/vault-loader.js";
import { registerPolicyGrantCommand } from "./grant.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const actual = await vi.importActual<typeof import("../../utils/vault-loader.js")>(
  "../../utils/vault-loader.js",
);

const run = buildCli(
  (program) => registerPolicyGrantCommand(program.command("policy")),
  ["policy", "grant"],
);

describe("policy grant --principal-type validation", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("rejects an invalid principal type with a clean message and grants nothing", async () => {
    await expect(
      run([
        "secret://x",
        "--principal-type",
        "banana",
        "--principal-id",
        "a",
        "--permissions",
        "read",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid principal type"));
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });

  it.each(["agent", "tool", "project", "user"])("accepts principal type %s", async (type) => {
    await run([
      "secret://x",
      "--principal-type",
      type,
      "--principal-id",
      "a",
      "--permissions",
      "read",
      "--json",
    ]);
    expect(mockEngine.grantPolicy).toHaveBeenCalledWith(
      expect.objectContaining({ principalType: type }),
      "cli-user",
      undefined,
    );
  });

  it("refuses a non-integer --expires as an INVALID_INPUT envelope under --json", async () => {
    await expect(
      run([
        "secret://k",
        "--principal-type",
        "agent",
        "--principal-id",
        "a",
        "--permissions",
        "use",
        "--expires",
        "1.5",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: "--expires must be a positive number of minutes",
    });
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });

  it("--expires is parsed before the vault opens: a typo on a locked vault reports INVALID_INPUT", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(
      new VaultError(ErrorCode.VAULT_LOCKED, "Vault is locked"),
    );
    try {
      await expect(
        run([
          "secret://k",
          "--principal-type",
          "agent",
          "--principal-id",
          "a",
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
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    } finally {
      vi.mocked(loadUnlockedEngine).mockReset();
      vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
    }
  });

  it("--expires past the latest time a date can hold is refused before the vault opens, naming the flag", async () => {
    await expect(
      run([
        "secret://k",
        "--principal-type",
        "agent",
        "--principal-id",
        "a",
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
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });

  it("an invalid --principal-type is refused as an INVALID_INPUT envelope under --json", async () => {
    await expect(
      run([
        "secret://k",
        "--principal-type",
        "bogus",
        "--principal-id",
        "a",
        "--permissions",
        "use",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: 'Invalid principal type: "bogus". Valid: agent, tool, project, user',
    });
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });

  it("an unknown permission is refused as an INVALID_INPUT envelope under --json", async () => {
    await expect(
      run([
        "secret://k",
        "--principal-type",
        "agent",
        "--principal-id",
        "a",
        "--permissions",
        "bogus",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0]))).toEqual({
      error: "INVALID_INPUT",
      message: 'Invalid permission: "bogus". Valid: list, read, use, create, rotate, revoke, admin',
    });
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });

  it("an unknown permission beside an invalid --principal-type reports the permission", async () => {
    await expect(
      run([
        "secret://k",
        "--principal-type",
        "bogus",
        "--principal-id",
        "a",
        "--permissions",
        "sudo",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message:
            'Invalid permission: "sudo". Valid: list, read, use, create, rotate, revoke, admin',
        }),
      ],
    ]);
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(0);
  });
});

describe("policy grant — an unknown handle with a bad permission, on a real engine", () => {
  let spies: CliSpies;
  let vaultDir: string;

  beforeEach(async () => {
    spies = spyCli();
    vi.clearAllMocks();
    vaultDir = mkdtempSync(join(tmpdir(), "harpoc-grant-"));
    const setup = actual.createEngine(vaultDir);
    try {
      await setup.initVault("test-password-123");
    } finally {
      await setup.destroy();
    }
  });

  afterEach(() => {
    try {
      vi.mocked(loadUnlockedEngine).mockReset();
      vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
      vi.mocked(resolveSecretId).mockReset();
      vi.mocked(resolveSecretId).mockResolvedValue("secret-id-1");
      spies.restore();
    } finally {
      rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  it("reports SECRET_NOT_FOUND, not the permission, and writes the failed policy.grant probe row", async () => {
    vi.mocked(loadUnlockedEngine).mockImplementationOnce(() => actual.loadUnlockedEngine(vaultDir));
    vi.mocked(resolveSecretId).mockImplementationOnce(actual.resolveSecretId);
    await expect(
      run([
        "secret://nope",
        "--principal-type",
        "agent",
        "--principal-id",
        "a",
        "--permissions",
        "bogus",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "SECRET_NOT_FOUND", message: "Secret not found: secret://nope" })],
    ]);

    const reader = await actual.loadUnlockedEngine(vaultDir);
    try {
      const rows = reader.queryAudit({ eventType: AuditEventType.POLICY_GRANT });
      expect(rows.map(({ success, detail }) => ({ success, detail }))).toEqual([
        { success: false, detail: { handle: "secret://nope", error: "SECRET_NOT_FOUND" } },
      ]);
    } finally {
      await reader.destroy();
    }
  });
});

// getting-started documents `policy grant
// --expires <minutes>`; the refusals above were its only pins.
describe("policy grant --expires", () => {
  let spies: CliSpies;

  beforeEach(() => {
    vi.clearAllMocks();
    spies = spyCli();
  });

  afterEach(() => {
    spies.restore();
  });

  it("maps --expires minutes onto an absolute expiresAt", async () => {
    const before = Date.now();
    await run([
      "secret://k",
      "--principal-type",
      "agent",
      "--principal-id",
      "agent-1",
      "--permissions",
      "use",
      "--expires",
      "60",
      "--json",
    ]);
    const after = Date.now();
    expect(mockEngine.grantPolicy).toHaveBeenCalledTimes(1);
    expect(mockEngine.grantPolicy).toHaveBeenCalledWith(
      {
        secretId: "secret-id-1",
        principalType: "agent",
        principalId: "agent-1",
        permissions: ["use"],
        expiresAt: expect.any(Number),
      },
      "cli-user",
      undefined,
    );
    const call = mockEngine.grantPolicy.mock.calls[0] as unknown[];
    const expiresAt = (call[0] as { expiresAt: number }).expiresAt;
    expect(expiresAt).toBeGreaterThanOrEqual(before + 60 * 60 * 1000);
    expect(expiresAt).toBeLessThanOrEqual(after + 60 * 60 * 1000);
  });
});
