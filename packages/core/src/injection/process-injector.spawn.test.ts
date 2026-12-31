import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ProcessAction } from "@harpoc/shared";
import { ErrorCode, VaultError } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import type { AuditLogger } from "../audit/audit-logger.js";
import { OK_STEP } from "./__fixtures__/git-suite.js";
import { ProcessInjector } from "./process-injector.js";
import { spawnCaptured } from "./spawn-captured.js";

vi.mock("./spawn-captured.js", () => ({ spawnCaptured: vi.fn() }));

/**
 * The process context's isolation wiring at the spawn seam. The Git and SSH
 * contexts pin the same hand-off in their own `*.spawn.test.ts` files; the
 * process context had no mocked-seam suite because its network-isolation cases
 * run against the real seam (process-injector.test.ts). A mocked seam is the
 * only portable way to observe the option the injector passes and the mechanism
 * it audits back — the real wrapper exists on neither Windows nor a
 * Landlock-less host.
 */

const NODE = process.execPath;
const SECRET = "sk-supersecret-abcdef123456";

const ACTION: ProcessAction = {
  type: "process",
  command: NODE,
  args: ["-e", "process.exit(0)"],
  env_var: "SECRET",
};

type SpawnOpts = { networkIsolation?: boolean; fsIsolation?: boolean };

describe("ProcessInjector filesystem isolation (§4.5.3 layer 4)", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("passes the policy flag into the spawn seam and audits mechanism + state", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, fs_isolation_mechanism: "landlock" });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [], fs_isolation: true },
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], SpawnOpts];
    expect(opts.fsIsolation).toBe(true);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({
          context: "process",
          fs_isolation: true,
          fs_isolation_mechanism: "landlock",
        }),
      }),
    );
  });

  it("audits and rethrows the fail-closed refusal from the seam", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockRejectedValue(VaultError.fsIsolationUnavailable("mocked"));
    await expect(
      audited.executeWithSecret(
        ACTION,
        new Uint8Array(Buffer.from(SECRET, "utf8")),
        { command_allowlist: [NODE], env_allowlist: [], fs_isolation: true },
        "secret-1",
      ),
    ).rejects.toMatchObject({ code: ErrorCode.FS_ISOLATION_UNAVAILABLE });
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        detail: expect.objectContaining({
          error: ErrorCode.FS_ISOLATION_UNAVAILABLE,
          fs_isolation: true,
        }),
      }),
    );
  });

  it("defaults to an un-isolated spawn and audits fs_isolation: false", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const [, , opts] = spawnMock.mock.calls[0] as [string, string[], SpawnOpts];
    expect(opts.fsIsolation).toBe(false);
    expect(opts.networkIsolation).toBe(false);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        success: true,
        detail: expect.objectContaining({ fs_isolation: false }),
      }),
    );
    // No mechanism key when no wrapper ran.
    const row = log.mock.calls[0]?.[0] as { detail: Record<string, unknown> };
    expect("fs_isolation_mechanism" in row.detail).toBe(false);
  });
});

describe("ProcessInjector output sanitization on the row", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
  });

  it("marks the audited result row sanitized when the spawn seam redacted output", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, redacted: true });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "process", sanitized: true });
  });

  it("leaves sanitized out of the row entirely when nothing was redacted", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("sanitized" in row.detail).toBe(false);
  });

  it("carries the descendant sweep's outcome onto the audited row of a timed-out spawn", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({
      ...OK_STEP,
      exit_code: null,
      timed_out: true,
      signal: "SIGKILL",
      descendant_sweep: { killed: 1, failed: true },
    });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      context: "process",
      timed_out: true,
      descendant_sweep: { killed: 1, failed: true },
    });
  });

  it("writes no descendant_sweep key when no sweep ran", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("descendant_sweep" in row.detail).toBe(false);
  });

  it("carries the spawn tier onto the row as tree_kill", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job" });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({ context: "process", tree_kill: "job" });
  });

  it("writes no tree_kill key when the result carries none (POSIX)", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("tree_kill" in row.detail).toBe(false);
  });

  it("threads the policy's strict_tree_exit into the spawn seam and onto the row", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue({ ...OK_STEP, tree_kill: "job", strict_tree_exit: true });
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [], strict_tree_exit: true },
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).toMatchObject({ strictTreeExit: true });
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect(row.detail).toMatchObject({
      context: "process",
      tree_kill: "job",
      strict_tree_exit: true,
    });
  });

  it("writes no strict_tree_exit key when the result carries none", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [] },
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).not.toHaveProperty("strictTreeExit", true);
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("strict_tree_exit" in row.detail).toBe(false);
  });

  /**
   * The crossed pin: the policy demanded strict tree exit
   * and the seam was told so, but the result carries no `strict_tree_exit`
   * key — the seam refused it, or ran on a build that never sets it. The row
   * reports what the SPAWN did, never what the policy asked for, so the key
   * must stay off. The two cases above vary policy and result together and
   * cannot tell a policy copy from a result copy apart.
   */
  it("the row's strict_tree_exit is copied from the result, never from the policy", async () => {
    const log = vi.fn();
    const audited = new ProcessInjector({ log } as unknown as AuditLogger);
    spawnMock.mockResolvedValue(OK_STEP);
    await audited.executeWithSecret(
      ACTION,
      new Uint8Array(Buffer.from(SECRET, "utf8")),
      { command_allowlist: [NODE], env_allowlist: [], strict_tree_exit: true },
      "secret-1",
    );
    expect(spawnMock.mock.calls[0]?.[2]).toMatchObject({ strictTreeExit: true });
    const row = log.mock.calls.at(-1)?.[0] as { detail: Record<string, unknown> };
    expect("strict_tree_exit" in row.detail).toBe(false);
  });
});

describe("ProcessInjector under pq_key_exchange", () => {
  const spawnMock = vi.mocked(spawnCaptured);

  beforeEach(() => {
    spawnMock.mockReset();
    spawnMock.mockResolvedValue(OK_STEP);
  });

  async function refusedUse(
    allowed: string[],
    code: ErrorCode,
    command = NODE,
  ): Promise<VaultError> {
    const log = vi.fn();

    const refusal = await expectVaultError(
      () =>
        new ProcessInjector({ log } as unknown as AuditLogger).executeWithSecret(
          { ...ACTION, command },
          new TextEncoder().encode(SECRET),
          { command_allowlist: allowed, env_allowlist: [], pq_key_exchange: true },
          "secret-1",
        ),
      code,
    );

    expect(spawnMock).toHaveBeenCalledTimes(0);
    expect(log.mock.calls).toStrictEqual([
      [
        {
          eventType: "secret.use",
          secretId: "secret-1",
          detail: { context: "process", command, args_count: 2, error: code },
          success: false,
        },
      ],
    ]);
    return refusal;
  }

  it("an allowed command is refused, no process spawned, with one failed row", async () => {
    const refusal = await refusedUse([NODE], ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
  });

  it("an allowed git is refused for the exchange, ahead of the refusal that names its own context", async () => {
    const refusal = await refusedUse(["git"], ErrorCode.PQ_KEY_EXCHANGE_REQUIRED, "git");

    expect(refusal.message).toBe(VaultError.pqKeyExchangeRequired("context").message);
  });

  it("a command off the allowlist keeps COMMAND_NOT_ALLOWED", async () => {
    await refusedUse([], ErrorCode.COMMAND_NOT_ALLOWED);
  });
});
