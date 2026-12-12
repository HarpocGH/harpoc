import { describe, expect, it } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { VaultText } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { splitHostPort, targetText } from "./host-port.js";

describe("splitHostPort — a host field that may embed :<port>", () => {
  it.each([
    ["db.example.com:6543", undefined, { host: "db.example.com", port: 6543, embedsPort: true }],
    ["db.example.com:6543", 7000, { host: "db.example.com", port: 7000, embedsPort: true }],
    ["db.example.com:1", undefined, { host: "db.example.com", port: 1, embedsPort: true }],
    ["db.example.com:65535", undefined, { host: "db.example.com", port: 65535, embedsPort: true }],
    ["db.example.com", undefined, { host: "db.example.com", port: 5432, embedsPort: false }],
    ["db.example.com", 7000, { host: "db.example.com", port: 7000, embedsPort: false }],
  ])("%s, port %s: as the three injectors split it", (hostField, portField, split) => {
    expect(splitHostPort(hostField, portField, 5432, VaultError.invalidInput)).toEqual(split);
  });

  it.each([
    [0, ErrorCode.INVALID_INPUT, VaultError.invalidInput],
    [65536, ErrorCode.INVALID_INPUT, VaultError.invalidInput],
    [0, ErrorCode.INVALID_DATABASE_CONFIG, VaultError.invalidDatabaseConfig],
    [65536, ErrorCode.INVALID_DATABASE_CONFIG, VaultError.invalidDatabaseConfig],
  ])(
    "an embedded port of %i is refused %s through the constructor handed in, in its fixed words",
    async (port, code, refuse: (message: VaultText) => VaultError) => {
      const err = await expectVaultError(
        () => splitHostPort(`db.example.com:${String(port)}`, undefined, 5432, refuse),
        code,
      );
      expect(err.message).toBe("embedded port out of range (1-65535)");
    },
  );

  const refusers: ReadonlyArray<readonly [ErrorCode, (message: VaultText) => VaultError]> = [
    [ErrorCode.INVALID_INPUT, VaultError.invalidInput],
    [ErrorCode.INVALID_DATABASE_CONFIG, VaultError.invalidDatabaseConfig],
  ];

  it.each(
    ["::1", "[::1]", "[::1]:993", "2001:db8::1:993", "2001:db8::1", "1:2:3"].flatMap((host) =>
      refusers.map(([code, refuse]) => [host, code, refuse] as const),
    ),
  )(
    "%s is refused %s through the constructor handed in, in its fixed words, before any split",
    async (host, code, refuse) => {
      const err = await expectVaultError(() => splitHostPort(host, undefined, 993, refuse), code);
      expect(err.message).toBe(
        "host must be a hostname or an IPv4 address, with an optional :<port>",
      );
    },
  );
});

describe("targetText", () => {
  it.each([
    [{ host: "db.example.com:6543" }, true, 6543, "db.example.com:6543"],
    [{ host: "db.example.com:6543", port: 7000 }, true, 7000, "db.example.com:6543:7000"],
    [{ host: "db.example.com" }, false, 5432, "db.example.com:5432"],
  ])("%o, embeds %s, port %i: %s", (action, embedsPort, port, text) => {
    expect(VaultError.invalidInput(targetText(action, embedsPort, port)).message).toBe(text);
  });
});
