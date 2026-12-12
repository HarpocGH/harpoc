import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { allZero, copiesOf } from "@harpoc/test-utils";
import { KeychainWrappingKeyStore } from "./keychain-store.js";
import { runKeystoreHelper } from "./keystore-helper.js";
import { KeyringWrappingKeyStore, SecretServiceWrappingKeyStore } from "./linux-keystores.js";
import type { WrappingKeyStore } from "./wrapping-key-store.js";

vi.mock("./keystore-helper.js", () => ({ runKeystoreHelper: vi.fn() }));

const KEY = new Uint8Array(32).fill(0x5c);
const KEY_HEX = Buffer.from(KEY).toString("hex");

const STORES: [string, () => WrappingKeyStore][] = [
  ["Keychain", () => new KeychainWrappingKeyStore({ executablePath: "/usr/bin/security" })],
  [
    "Secret Service",
    () => new SecretServiceWrappingKeyStore({ executablePath: "/usr/bin/secret-tool" }),
  ],
  ["kernel keyring", () => new KeyringWrappingKeyStore({ executablePath: "/usr/bin/keyctl" })],
];

let from: MockInstance<typeof Buffer.from>;

beforeEach(() => {
  vi.mocked(runKeystoreHelper).mockReset();
  from = vi.spyOn(Buffer, "from");
});

afterEach(() => {
  vi.restoreAllMocks();
});

function decodedFrom(hex: string): Uint8Array[] {
  const calls = from.mock.calls as unknown[][];
  return calls.flatMap((args, at) =>
    args[0] === hex && args[1] === "hex" ? [from.mock.results[at]?.value as Uint8Array] : [],
  );
}

describe("the key store bridges zero the buffers that hold a wrapping key", () => {
  it.each(STORES)(
    "%s load: the buffer it decodes the key's hex into is zero once it returns, the key its own",
    async (name, make) => {
      if (name === "kernel keyring") {
        vi.mocked(runKeystoreHelper).mockResolvedValueOnce({
          stdout: "123\n",
          stderr: "",
          exitCode: 0,
        });
      }
      vi.mocked(runKeystoreHelper).mockResolvedValueOnce({
        stdout: `${KEY_HEX}\n`,
        stderr: "",
        exitCode: 0,
      });

      const key = (await make().loadWrappingKey()) as Uint8Array;

      expect(Buffer.from(key.buffer, key.byteOffset, key.byteLength).equals(Buffer.from(KEY))).toBe(
        true,
      );
      const decoded = decodedFrom(KEY_HEX);
      expect(decoded.length).toBe(1);
      expect(decoded.map(allZero)).toEqual([true]);
    },
  );

  it.each(STORES)(
    "%s store: the key is encoded through a view, no copy of it made",
    async (_, make) => {
      vi.mocked(runKeystoreHelper).mockResolvedValue({ stdout: "", stderr: "", exitCode: 0 });
      const key = new Uint8Array(KEY);

      await make().storeWrappingKey(key);

      expect(copiesOf(from, key).length).toBe(0);
    },
  );
});
