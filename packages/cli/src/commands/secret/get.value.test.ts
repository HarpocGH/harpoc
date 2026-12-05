import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import type { RestMode } from "../../utils/rest-mode.js";

const { mockEngine, mockClient, mockRestModeOf } = vi.hoisted(() => ({
  mockEngine: {
    getSecretValue: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockClient: {
    getSecretValue: vi.fn(),
  },
  mockRestModeOf: vi.fn(),
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));
vi.mock("../../utils/rest-mode.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../utils/rest-mode.js")>()),
  restModeOf: mockRestModeOf,
}));

import { registerSecretGetCommand } from "./get.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";

const HANDLE = "secret://api-key";
const VALUE_TEXT = "zq-cli-get-value";
const realDecode = TextDecoder.prototype.decode;

let spies: CliSpies;
let stdoutWriteSpy: MockInstance;
let value: Uint8Array;

beforeEach(() => {
  vi.clearAllMocks();
  value = new TextEncoder().encode(VALUE_TEXT);
  mockEngine.getSecretValue.mockResolvedValue(value);
  mockClient.getSecretValue.mockResolvedValue(value);
  mockRestModeOf.mockReturnValue(undefined);
  spies = spyCli();
  stdoutWriteSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});

afterEach(() => {
  spies.restore();
  stdoutWriteSpy.mockRestore();
});

const run = buildCli(
  (program) => registerSecretGetCommand(program.command("secret")),
  ["secret", "get"],
);

/** A decode that throws where it is handed the value; any other decode runs as it would. */
function failDecodeOfValue(): MockInstance {
  return vi.spyOn(TextDecoder.prototype, "decode").mockImplementation(function (
    this: TextDecoder,
    ...args: Parameters<TextDecoder["decode"]>
  ) {
    if (args[0] === value) throw new Error("the decode failed");
    return realDecode.apply(this, args);
  });
}

describe("secret get --value zeroes the value the engine handed it", () => {
  it("prints the value raw, and the value is zero once the command returned", async () => {
    await run([HANDLE, "--value"]);

    expect(stdoutWriteSpy.mock.calls[0]?.[0] === VALUE_TEXT).toBe(true);
    expect(value.every((byte) => byte === 0)).toBe(true);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("prints the value under --json, and the value is zero once the command returned", async () => {
    await run([HANDLE, "--value", "--json"]);

    expect(spies.stdout() === JSON.stringify({ handle: HANDLE, value: VALUE_TEXT }, null, 2)).toBe(
      true,
    );
    expect(value.every((byte) => byte === 0)).toBe(true);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("zeroes the value where the decode throws after the engine answered", async () => {
    const decode = failDecodeOfValue();
    try {
      await expect(run([HANDLE, "--value"])).rejects.toThrow("process.exit");
    } finally {
      decode.mockRestore();
    }

    expect(spies.stderr()).toBe("Error: the command failed unexpectedly");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(stdoutWriteSpy).not.toHaveBeenCalled();
    expect(value.every((byte) => byte === 0)).toBe(true);
  });
});

describe("secret get --value under --url zeroes the value the REST client handed it", () => {
  beforeEach(() => {
    mockRestModeOf.mockReturnValue({ client: mockClient } as unknown as RestMode);
  });

  it("prints the value raw, and the value is zero once the command returned", async () => {
    await run([HANDLE, "--value"]);

    expect(mockClient.getSecretValue).toHaveBeenCalledWith(HANDLE);
    expect(mockEngine.getSecretValue).not.toHaveBeenCalled();
    expect(stdoutWriteSpy.mock.calls[0]?.[0] === VALUE_TEXT).toBe(true);
    expect(value.every((byte) => byte === 0)).toBe(true);
  });

  it("prints the value under --json, and the value is zero once the command returned", async () => {
    await run([HANDLE, "--value", "--json"]);

    expect(mockClient.getSecretValue).toHaveBeenCalledWith(HANDLE);
    expect(mockEngine.getSecretValue).not.toHaveBeenCalled();
    expect(spies.stdout() === JSON.stringify({ handle: HANDLE, value: VALUE_TEXT }, null, 2)).toBe(
      true,
    );
    expect(value.every((byte) => byte === 0)).toBe(true);
  });

  it("zeroes the value where the decode throws after the client answered", async () => {
    const decode = failDecodeOfValue();
    try {
      await expect(run([HANDLE, "--value"])).rejects.toThrow("process.exit");
    } finally {
      decode.mockRestore();
    }

    expect(mockClient.getSecretValue).toHaveBeenCalledWith(HANDLE);
    expect(spies.stderr()).toBe("Error: the command failed unexpectedly");
    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(stdoutWriteSpy).not.toHaveBeenCalled();
    expect(value.every((byte) => byte === 0)).toBe(true);
  });
});
