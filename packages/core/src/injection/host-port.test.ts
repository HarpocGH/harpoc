import { describe, expect, it } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { VaultText } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import {
  isPortNumber,
  sentPortRefusal,
  splitHostPort,
  targetPort,
  targetText,
} from "./host-port.js";

describe("splitHostPort — a host field that may embed :<port>", () => {
  it.each([
    ["db.example.com:6543", undefined, { host: "db.example.com", port: 6543, embedsPort: true }],
    ["db.example.com:6543", 7000, { host: "db.example.com", port: 7000, embedsPort: true }],
    ["db.example.com:1", undefined, { host: "db.example.com", port: 1, embedsPort: true }],
    ["db.example.com:65535", undefined, { host: "db.example.com", port: 65535, embedsPort: true }],
    ["db.example.com", undefined, { host: "db.example.com", port: 5432, embedsPort: false }],
    ["db.example.com", 7000, { host: "db.example.com", port: 7000, embedsPort: false }],
  ])(
    "%s, port %s: as the three injectors split it, the default beside it",
    (hostField, portField, split) => {
      expect(splitHostPort(hostField, portField, 5432, VaultError.invalidInput)).toEqual({
        ...split,
        defaultPort: 5432,
      });
    },
  );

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

const PORT_TEXT = "port must be an integer from 1 to 65535";

const REFUSED_PORTS: ReadonlyArray<readonly [string, unknown]> = [
  ['the string "5433"', "5433"],
  ["0", 0],
  ["65536", 65_536],
  ["22.5", 22.5],
  ["an object", { port: 22 }],
  ["NaN", Number.NaN],
  ["-1", -1],
  ["an array holding 22", [22]],
  ["true", true],
];

describe("the port test of every context", () => {
  it.each([
    ["absent", undefined],
    ["null", null],
    ["1", 1],
    ["65535", 65_535],
  ])("a port that is %s is not refused", (_label, port) => {
    expect(sentPortRefusal(port)).toBeUndefined();
  });

  it.each(REFUSED_PORTS)("a port that is %s is refused in the fixed words", (_label, port) => {
    expect(VaultError.invalidInput(sentPortRefusal(port) as VaultText).message).toBe(PORT_TEXT);
  });

  it("only an integer from 1 to 65535 is a port number, absent and null not", () => {
    for (const port of [1, 22, 65_535]) expect(isPortNumber(port)).toBe(true);
    for (const port of [undefined, null, ...REFUSED_PORTS.map(([, value]) => value)]) {
      expect(isPortNumber(port)).toBe(false);
    }
  });
});

describe("targetPort — the port a row names", () => {
  it.each([
    ["mail.example.com:465", 2525, 465, 2525],
    ["mail.example.com:465", undefined, 587, 465],
    ["mail.example.com:465", null, 587, 465],
    ["mail.example.com", undefined, 587, 587],
    ["mail.example.com", null, 993, 993],
    ["mail.example.com", 1, 993, 1],
    ["mail.example.com:1", 65_535, 993, 65_535],
  ])(
    "host %s, port %s, default %i: %i, the port the split hands the dial",
    (host, port, defaultPort, named) => {
      expect(targetPort(host, port, defaultPort)).toBe(named);
      expect(
        splitHostPort(host, port as number | undefined, defaultPort, VaultError.invalidInput).port,
      ).toBe(named);
    },
  );

  it.each(REFUSED_PORTS)("a sent port that is %s: nothing, whatever the host", (_label, port) => {
    for (const host of ["mail.example.com", "mail.example.com:465"]) {
      expect(targetPort(host, port, 587)).toBeUndefined();
    }
  });

  it.each([
    "::1",
    "[::1]",
    "[::1]:993",
    "2001:db8::1",
    "mail.example.com:0",
    "mail.example.com:70000",
  ])("a host the split refuses, %s: nothing, without a throw", (host) => {
    expect(targetPort(host, undefined, 993)).toBeUndefined();
    expect(targetPort(host, 993, 993)).toBeUndefined();
  });

  it.each([
    ["a number", 123],
    ["null", null],
    ["absent", undefined],
    ["an object", {}],
    ["an array", ["mail.example.com"]],
  ])("a host that is %s: nothing, without a throw", (_label, host) => {
    expect(targetPort(host, undefined, 993)).toBeUndefined();
    expect(targetPort(host, 993, 993)).toBeUndefined();
  });

  it("an engine without a default port, nothing sent or embedded: nothing", () => {
    expect(targetPort("db.example.com", undefined, undefined as unknown as number)).toBeUndefined();
    expect(targetPort("db.example.com:26257", undefined, undefined as unknown as number)).toBe(
      26_257,
    );
  });
});
