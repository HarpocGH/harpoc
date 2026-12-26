import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import type { ProxyCaCreated, ProxyCaStatus } from "@harpoc/core";
import { ErrorCode, VaultError } from "@harpoc/shared";

const { mockEngine, mockCreateCa, mockNormalizeHost } = vi.hoisted(() => ({
  mockEngine: {
    createProxyCa: vi.fn(),
    planClassicalProxyCa: vi.fn(),
    proxyCaCertificate: vi.fn(),
    proxyCaStatus: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
  mockCreateCa: vi.fn(),
  mockNormalizeHost: vi.fn(),
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

vi.mock("@harpoc/cert-manager", () => ({
  createCa: mockCreateCa,
  normalizeHost: mockNormalizeHost,
  MAX_UNCONSTRAINED_CA_DAYS: 30,
}));

import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { registerProxyCaCommands } from "./ca.js";
import { buildCli, spyCli, type CliSpies } from "../../__fixtures__/cli-harness.js";
import { expectAbsent } from "@harpoc/test-utils";

const run = buildCli(
  (program) => registerProxyCaCommands(program.command("proxy")),
  ["proxy", "ca"],
);

/** Fixture material: the strings the mocked issuer returns — no key is generated here. */
const CERT_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIBfixtureINTERMEDIATE\n-----END CERTIFICATE-----\n";
const ROOT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBfixtureROOT\n-----END CERTIFICATE-----\n";
const KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIGHfixturecaKEYbody\n-----END PRIVATE KEY-----\n";
const CA_FP =
  "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
const ROOT_FP =
  "01:02:03:04:05:06:07:08:01:02:03:04:05:06:07:08:01:02:03:04:05:06:07:08:01:02:03:04:05:06:07:08";
const NOT_AFTER = Date.UTC(2036, 10, 6, 10, 33, 14);
const NOT_AFTER_ISO = "2036-11-06T10:33:14.000Z";
const ROOT_NOT_AFTER = Date.UTC(2036, 10, 6, 10, 33, 15);
const ROOT_NOT_AFTER_ISO = "2036-11-06T10:33:15.000Z";
const CLASSICAL_ROOT_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIBfixtureCLASSICALROOT\n-----END CERTIFICATE-----\n";
const CLASSICAL_ROOT_FP =
  "0A:0B:0C:0D:0E:0F:07:08:0A:0B:0C:0D:0E:0F:07:08:0A:0B:0C:0D:0E:0F:07:08:0A:0B:0C:0D:0E:0F:07:08";

const PRIMARY_NOT_BEFORE = Date.UTC(2026, 11, 26, 12);
const PRIMARY_NOT_AFTER = Date.UTC(2035, 2, 14, 12);
const PRIMARY_NOT_AFTER_ISO = "2035-03-14T12:00:00.000Z";

/** The issuer's refusal text, as `normalizeHost` throws it (the issuer's grammar is its own suite's). */
const HOST_REFUSAL = "host must be an ASCII DNS name or an IP literal";
const CA_KEY_BODY = "fixturecaKEYbody";

let spies: CliSpies;
let writeSpy: MockInstance;
let dir: string;

function created(hosts: string[], unconstrained: boolean, replaced = false): ProxyCaCreated {
  return {
    handle: "secret://harpoc-ca",
    hosts,
    unconstrained,
    notAfter: NOT_AFTER,
    fingerprint256: CA_FP,
    rootNotAfter: ROOT_NOT_AFTER,
    rootFingerprint256: ROOT_FP,
    keyAlgorithm: "ML-DSA-65",
    keyClass: "post-quantum",
    replaced,
    classicalRevoked: false,
  };
}

function createdClassical(
  hosts: string[],
  unconstrained: boolean,
  replaced = false,
): ProxyCaCreated {
  return {
    ...created(hosts, unconstrained, replaced),
    handle: "secret://harpoc-ca-classical",
    keyAlgorithm: "EC P-384",
    keyClass: "classical",
  };
}

function primaryStatus(overrides: Partial<ProxyCaStatus> = {}): ProxyCaStatus {
  return {
    handle: "secret://harpoc-ca",
    role: "primary",
    state: "live",
    keyAlgorithm: "ML-DSA-65",
    keyClass: "post-quantum",
    hosts: ["api.github.com"],
    unconstrained: false,
    notBefore: PRIMARY_NOT_BEFORE,
    notAfter: PRIMARY_NOT_AFTER,
    fingerprint256: CA_FP,
    rootNotAfter: PRIMARY_NOT_AFTER,
    rootFingerprint256: ROOT_FP,
    ...overrides,
  };
}

function classicalStatus(overrides: Partial<ProxyCaStatus> = {}): ProxyCaStatus {
  return {
    ...primaryStatus(),
    handle: "secret://harpoc-ca-classical",
    role: "classical",
    keyAlgorithm: "EC P-384",
    keyClass: "classical",
    notAfter: NOT_AFTER,
    rootNotAfter: ROOT_NOT_AFTER,
    rootFingerprint256: CLASSICAL_ROOT_FP,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  spies = spyCli();
  writeSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  dir = mkdtempSync(join(tmpdir(), "harpoc-proxy-ca-cli-"));
  mockNormalizeHost.mockImplementation((host: string) => {
    if (!/^[a-z0-9.:-]+$/i.test(host) || host.startsWith(".") || host.startsWith("-")) {
      throw VaultError.invalidInput(HOST_REFUSAL);
    }
    return host.toLowerCase();
  });
  mockCreateCa.mockReturnValue({ certPem: CERT_PEM, keyPem: KEY_PEM, rootPem: ROOT_PEM });
  mockEngine.createProxyCa.mockImplementation(
    async (input: { hosts: string[]; unconstrained: boolean; classical?: boolean }) =>
      (input.classical === true ? createdClassical : created)(input.hosts, input.unconstrained),
  );
  mockEngine.proxyCaCertificate.mockImplementation(async (options?: { classical?: boolean }) => {
    const classical = options?.classical === true;
    return {
      handle: classical ? "secret://harpoc-ca-classical" : "secret://harpoc-ca",
      certPem: classical ? CLASSICAL_ROOT_PEM : ROOT_PEM,
      notBefore: ROOT_NOT_AFTER - 3650 * 86_400_000,
      notAfter: ROOT_NOT_AFTER,
      fingerprint256: classical ? CLASSICAL_ROOT_FP : ROOT_FP,
    };
  });
  mockEngine.proxyCaStatus.mockResolvedValue([primaryStatus(), classicalStatus()]);
  mockEngine.planClassicalProxyCa.mockResolvedValue({
    hosts: ["api.github.com"],
    unconstrained: false,
    primaryNotAfter: PRIMARY_NOT_AFTER,
  });
});

afterEach(() => {
  writeSpy.mockRestore();
  spies.restore();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** Everything the command printed, on every channel: the key's body must be in none of it. */
function everything(): string {
  return [spies.stdout(), spies.stderr(), writeSpy.mock.calls.map(String).join("")].join("\n");
}

describe("proxy ca init — a name-constrained CA", () => {
  it("issues through cert-manager with the hosts and 3650 days, stores the three PEMs and the hosts, prints both expiries and fingerprints — never the key", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--name-constraints", "127.0.0.1"]);

    expect(mockNormalizeHost.mock.calls).toEqual([["api.github.com"], ["127.0.0.1"]]);
    expect(mockCreateCa.mock.calls).toEqual([
      [
        {
          algorithm: "ml-dsa-65",
          permittedHosts: ["api.github.com", "127.0.0.1"],
          validityDays: 3650,
        },
      ],
    ]);
    expect(mockEngine.createProxyCa.mock.calls).toEqual([
      [
        {
          certPem: CERT_PEM,
          keyPem: KEY_PEM,
          rootPem: ROOT_PEM,
          hosts: ["api.github.com", "127.0.0.1"],
          unconstrained: false,
          classical: false,
          force: false,
        },
      ],
    ]);
    expectAbsent(everything(), CA_KEY_BODY);
    expect(spies.stdout()).toBe(
      [
        "Handle            secret://harpoc-ca",
        "Hosts             api.github.com, 127.0.0.1",
        "Name constraints  the hosts, in both certificates",
        "Algorithm         ML-DSA-65",
        "Class             post-quantum",
        `Root not after    ${ROOT_NOT_AFTER_ISO}`,
        `Root SHA-256      ${ROOT_FP}`,
        `CA not after      ${NOT_AFTER_ISO}`,
        `CA SHA-256        ${CA_FP}`,
      ].join("\n"),
    );
    expect(spies.stderr()).toBe(
      "OK: Harpoc CA created. Restart server start --proxy to serve CONNECT with it: it writes the root as <consumer>/ca.pem into every consumer directory, and harpoc proxy ca export prints it for any other consumer.",
    );
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("makes ML-DSA-65: the issuer is told so, and the record names the algorithm and its class", async () => {
    await run(["init", "--name-constraints", "api.github.com"]);

    expect(mockCreateCa).toHaveBeenCalledWith(expect.objectContaining({ algorithm: "ml-dsa-65" }));
    const lines = spies.stdout().split("\n");
    expect(lines).toContain("Algorithm         ML-DSA-65");
    expect(lines).toContain("Class             post-quantum");
    expect(mockEngine.proxyCaStatus).toHaveBeenCalledTimes(0);
  });

  it("--json prints the record as one object", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--json"]);

    expectAbsent(everything(), CA_KEY_BODY);
    expect(JSON.parse(spies.stdout())).toEqual(created(["api.github.com"], false));
  });

  it("--json prints nothing beside the object: no OK line, and no warning for the fallback", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--json"]);
    await run(["init", "--name-constraints", "api.github.com", "--unconstrained", "--json"]);

    expect(mockEngine.createProxyCa).toHaveBeenCalledTimes(2);
    expect(spies.stderr()).toBe("");
  });

  it("drops a host repeated after normalizing", async () => {
    await run([
      "init",
      "--name-constraints",
      "API.GitHub.com",
      "--name-constraints",
      "api.github.com",
    ]);

    expect(mockCreateCa.mock.calls[0]?.[0]).toMatchObject({ permittedHosts: ["api.github.com"] });
  });

  it("--days sets the lifetime within 3650", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--days", "365"]);

    expect(mockCreateCa.mock.calls[0]?.[0]).toMatchObject({ validityDays: 365 });
  });

  it("--force replaces: the engine is asked to, and the line names the revocation and the re-export", async () => {
    mockEngine.createProxyCa.mockResolvedValueOnce(created(["api.github.com"], false, true));

    await run(["init", "--name-constraints", "api.github.com", "--force"]);

    expect(mockEngine.createProxyCa.mock.calls[0]?.[0]).toMatchObject({ force: true });
    expect(spies.stderr()).toBe(
      "OK: Harpoc CA replaced: the previous one is revoked. Restart server start --proxy (it rewrites <consumer>/ca.pem) and re-export the root for every consumer outside the runtime directory (harpoc proxy ca export).",
    );
  });

  it.each([
    { label: "a forced primary", argv: ["--force"], replaced: true },
    { label: "a primary whose predecessor is gone", argv: [], replaced: false },
  ])(
    "$label says that the classical CA went with it and how to make a new one",
    async ({ argv, replaced }) => {
      mockEngine.createProxyCa.mockResolvedValueOnce({
        ...created(["api.github.com"], false, replaced),
        classicalRevoked: true,
      });

      await run(["init", "--name-constraints", "api.github.com", ...argv]);

      expect(spies.errorSpy.mock.calls).toEqual([
        [
          "Warning: the classical Harpoc CA (secret://harpoc-ca-classical) is revoked too: it was made beside the previous Harpoc CA. harpoc proxy ca init --classical makes a new one.",
        ],
        [
          expect.stringMatching(
            replaced ? /^OK: Harpoc CA replaced: / : /^OK: Harpoc CA created\. /,
          ),
        ],
      ]);
    },
  );

  it("--json names a classical CA that went with the replaced one in the object alone", async () => {
    const record = { ...created(["api.github.com"], false, true), classicalRevoked: true };
    mockEngine.createProxyCa.mockResolvedValueOnce(record);

    await run(["init", "--name-constraints", "api.github.com", "--force", "--json"]);

    expect(JSON.parse(spies.stdout())).toEqual(record);
    expect(spies.stderr()).toBe("");
  });

  it("an engine refusal (a CA exists) renders as the CLI renders DUPLICATE_SECRET (no code prefix) and destroys the engine", async () => {
    mockEngine.createProxyCa.mockRejectedValueOnce(
      new VaultError(
        ErrorCode.DUPLICATE_SECRET,
        "The Harpoc CA already exists (secret://harpoc-ca); harpoc proxy ca init --force replaces it",
      ),
    );

    await expect(run(["init", "--name-constraints", "api.github.com"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: The Harpoc CA already exists (secret://harpoc-ca); harpoc proxy ca init --force replaces it",
      ],
    ]);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

// --unconstrained names the certificates alone; the host list still bounds the proxy.
describe("proxy ca init --unconstrained — the fallback", () => {
  it("issues without constraints for 7 days, stores the hosts with the flag, and warns on stderr", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--unconstrained"]);

    expect(mockNormalizeHost.mock.calls).toEqual([["api.github.com"]]);
    expect(mockCreateCa.mock.calls).toEqual([
      [{ algorithm: "ml-dsa-65", permittedHosts: [], unconstrained: true, validityDays: 7 }],
    ]);
    expect(mockEngine.createProxyCa.mock.calls[0]?.[0]).toMatchObject({
      hosts: ["api.github.com"],
      unconstrained: true,
    });
    expect(spies.stdout().split("\n").slice(1, 3)).toEqual([
      "Hosts             api.github.com",
      "Name constraints  none (unconstrained certificates)",
    ]);
    expect(spies.errorSpy.mock.calls[0]).toEqual([
      `Warning: the Harpoc CA's certificates are unconstrained — a client trusting its root accepts a certificate for any host signed with its key, until ${NOT_AFTER_ISO}; the proxy itself serves CONNECT for the listed hosts alone.`,
    ]);
  });

  it("--days 30 is the longest fallback", async () => {
    await run(["init", "--name-constraints", "api.github.com", "--unconstrained", "--days", "30"]);

    expect(mockCreateCa.mock.calls[0]?.[0]).toMatchObject({ validityDays: 30 });
  });
});

describe("proxy ca init --classical — a P-384 CA beside the primary", () => {
  it("takes its names from the primary, 365 days and the primary's end as the latest", async () => {
    await run(["init", "--classical"]);

    expect(mockEngine.planClassicalProxyCa.mock.calls).toEqual([[{ days: undefined }]]);
    expect(mockEngine.proxyCaStatus).toHaveBeenCalledTimes(0);
    expect(mockCreateCa).toHaveBeenCalledWith({
      algorithm: "p-384",
      permittedHosts: ["api.github.com"],
      validityDays: 365,
      latest: new Date(PRIMARY_NOT_AFTER),
    });
    expect(mockEngine.createProxyCa).toHaveBeenCalledWith(
      expect.objectContaining({ classical: true, hosts: ["api.github.com"] }),
    );
    expect(mockEngine.createProxyCa.mock.calls).toEqual([
      [
        {
          certPem: CERT_PEM,
          keyPem: KEY_PEM,
          rootPem: ROOT_PEM,
          hosts: ["api.github.com"],
          unconstrained: false,
          classical: true,
          force: false,
        },
      ],
    ]);
    expectAbsent(everything(), CA_KEY_BODY);
    expect(spies.stdout()).toBe(
      [
        "Handle            secret://harpoc-ca-classical",
        "Hosts             api.github.com",
        "Name constraints  the hosts, in both certificates",
        "Algorithm         EC P-384",
        "Class             classical",
        `Root not after    ${ROOT_NOT_AFTER_ISO}`,
        `Root SHA-256      ${ROOT_FP}`,
        `CA not after      ${NOT_AFTER_ISO}`,
        `CA SHA-256        ${CA_FP}`,
      ].join("\n"),
    );
    expect(spies.stderr()).toBe(
      "OK: Classical Harpoc CA created beside secret://harpoc-ca, which is unchanged. Restart server start --proxy with --proxy-classical agent=<name> for each agent whose client cannot validate the ML-DSA-65 chain: it writes this root as that agent's <consumer>/ca.pem, and harpoc proxy ca export --classical prints it for a consumer outside the runtime directory.",
    );
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("--force replaces the classical CA alone: the engine is asked to, and the line says that the primary stays", async () => {
    mockEngine.createProxyCa.mockResolvedValueOnce(
      createdClassical(["api.github.com"], false, true),
    );

    await run(["init", "--classical", "--force"]);

    expect(mockEngine.planClassicalProxyCa).toHaveBeenCalledTimes(1);
    expect(mockEngine.proxyCaStatus).toHaveBeenCalledTimes(0);
    expect(mockEngine.createProxyCa.mock.calls[0]?.[0]).toMatchObject({
      classical: true,
      force: true,
    });
    expect(spies.stderr()).toBe(
      "OK: Classical Harpoc CA replaced: the previous one is revoked, secret://harpoc-ca is unchanged. Restart server start --proxy (it rewrites the <consumer>/ca.pem of each --proxy-classical agent) and re-export the root for every such consumer outside the runtime directory (harpoc proxy ca export --classical).",
    );
  });

  it("hands a given --days to the engine's plan and to the issuer", async () => {
    await run(["init", "--classical", "--days", "3000"]);

    expect(mockEngine.planClassicalProxyCa.mock.calls).toEqual([[{ days: 3000 }]]);
    expect(mockCreateCa.mock.calls[0]?.[0]).toMatchObject({
      validityDays: 3000,
      latest: new Date(PRIMARY_NOT_AFTER),
    });
  });

  it.each([
    {
      label: "no live primary",
      refusal: VaultError.proxyClassicalCaNotConfigured("no-primary"),
      line: "Error: [CERT_NOT_CONFIGURED] A classical Harpoc CA stands beside a live ML-DSA-65 CA alone, and this vault holds no live CA (secret://harpoc-ca): run harpoc proxy ca init, then harpoc proxy ca init --classical",
    },
    {
      label: "a --days it does not take",
      refusal: VaultError.invalidInput("--days 31: the engine's own words"),
      line: "Error: [INVALID_INPUT] --days 31: the engine's own words",
    },
  ])(
    "prints the engine's refusal of the plan ($label) in its words, and makes no key",
    async ({ refusal, line }) => {
      mockEngine.planClassicalProxyCa.mockRejectedValueOnce(refusal);

      await expect(run(["init", "--classical", "--days", "31"])).rejects.toThrow("process.exit");

      expect(spies.errorSpy.mock.calls).toEqual([[line]]);
      expect(spies.stdout()).toBe("");
      expect(mockCreateCa).toHaveBeenCalledTimes(0);
      expect(mockEngine.createProxyCa).toHaveBeenCalledTimes(0);
      expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    },
  );

  it("beside an unconstrained primary it is unconstrained too, for 30 days or until the primary's end, and warns by its own name", async () => {
    mockEngine.planClassicalProxyCa.mockResolvedValue({
      hosts: ["api.github.com"],
      unconstrained: true,
      primaryNotAfter: PRIMARY_NOT_AFTER,
    });

    await run(["init", "--classical"]);

    expect(mockCreateCa.mock.calls).toEqual([
      [
        {
          algorithm: "p-384",
          permittedHosts: [],
          unconstrained: true,
          validityDays: 30,
          latest: new Date(PRIMARY_NOT_AFTER),
        },
      ],
    ]);
    expect(mockEngine.createProxyCa.mock.calls[0]?.[0]).toMatchObject({
      hosts: ["api.github.com"],
      unconstrained: true,
      classical: true,
    });
    expect(spies.errorSpy.mock.calls[0]).toEqual([
      `Warning: the classical Harpoc CA's certificates are unconstrained — a client trusting its root accepts a certificate for any host signed with its key, until ${NOT_AFTER_ISO}; the proxy itself serves CONNECT for the listed hosts alone.`,
    ]);
  });
});

describe("proxy ca init — refusals, before the vault opens", () => {
  const NEEDS_HOSTS =
    "Error: [INVALID_INPUT] proxy ca init needs --name-constraints <host> (repeatable): the hosts the proxy serves CONNECT for, with --unconstrained too";

  it.each([
    { label: "no --name-constraints", argv: ["init"], line: NEEDS_HOSTS },
    {
      label: "--unconstrained without a host",
      argv: ["init", "--unconstrained"],
      line: NEEDS_HOSTS,
    },
    {
      label: "an unconstrained --days over 30 (never clamped)",
      argv: ["init", "--name-constraints", "api.github.com", "--unconstrained", "--days", "31"],
      line: 'Error: [INVALID_INPUT] Invalid --days "31". Must be 1-30.',
    },
    {
      label: "a constrained --days over 3650",
      argv: ["init", "--name-constraints", "api.github.com", "--days", "3651"],
      line: 'Error: [INVALID_INPUT] Invalid --days "3651". Must be 1-3650.',
    },
    {
      label: "a hex --days",
      argv: ["init", "--name-constraints", "api.github.com", "--days", "0x10"],
      line: 'Error: [INVALID_INPUT] Invalid --days "0x10". Must be 1-3650.',
    },
    {
      label: "--classical with --name-constraints",
      argv: ["init", "--classical", "--name-constraints", "api.github.com"],
      line: "Error: [INVALID_INPUT] --classical takes no --name-constraints: the classical Harpoc CA has the hosts of secret://harpoc-ca",
    },
    {
      label: "--classical with --unconstrained",
      argv: ["init", "--classical", "--unconstrained"],
      line: "Error: [INVALID_INPUT] --classical takes no --unconstrained: the classical Harpoc CA is constrained or not as secret://harpoc-ca is",
    },
    {
      label: "a --classical --days over 3650",
      argv: ["init", "--classical", "--days", "3651"],
      line: 'Error: [INVALID_INPUT] Invalid --days "3651". Must be 1-3650.',
    },
    ...["https://api.github.com", "*.github.com", ".github.com", "--force"].map((host) => ({
      label: `the host ${JSON.stringify(host)} (the issuer's refusal, prefixed)`,
      argv: ["init", "--name-constraints", host],
      line: `Error: [INVALID_INPUT] --name-constraints ${JSON.stringify(host)}: ${HOST_REFUSAL}`,
    })),
  ])("refuses $label", async ({ argv, line }) => {
    await expect(run(argv)).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy.mock.calls).toEqual([[line]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockCreateCa).toHaveBeenCalledTimes(0);
  });

  it("renders a refusal through the --json envelope", async () => {
    await expect(run(["init", "--json"])).rejects.toThrow("process.exit");

    expect(JSON.parse(spies.stderr())).toEqual({
      error: "INVALID_INPUT",
      message:
        "proxy ca init needs --name-constraints <host> (repeatable): the hosts the proxy serves CONNECT for, with --unconstrained too",
    });
  });
});

describe("proxy ca status", () => {
  it("prints one record a CA, the primary first, and destroys the engine", async () => {
    mockEngine.proxyCaStatus.mockResolvedValue([
      primaryStatus({ hosts: ["api.github.com", "127.0.0.1"], notAfter: NOT_AFTER }),
      classicalStatus({ hosts: ["api.github.com", "127.0.0.1"], state: "not-served" }),
    ]);

    await run(["status"]);

    expect(spies.stdout()).toBe(
      [
        "Handle            secret://harpoc-ca",
        "Role              primary",
        "State             live",
        "Algorithm         ML-DSA-65",
        "Class             post-quantum",
        "Hosts             api.github.com, 127.0.0.1",
        "Name constraints  the hosts, in both certificates",
        `Root not after    ${PRIMARY_NOT_AFTER_ISO}`,
        `Root SHA-256      ${ROOT_FP}`,
        `CA not after      ${NOT_AFTER_ISO}`,
        `CA SHA-256        ${CA_FP}`,
        "",
        "Handle            secret://harpoc-ca-classical",
        "Role              classical",
        "State             not-served",
        "Algorithm         EC P-384",
        "Class             classical",
        "Hosts             api.github.com, 127.0.0.1",
        "Name constraints  the hosts, in both certificates",
        `Root not after    ${ROOT_NOT_AFTER_ISO}`,
        `Root SHA-256      ${CLASSICAL_ROOT_FP}`,
        `CA not after      ${NOT_AFTER_ISO}`,
        `CA SHA-256        ${CA_FP}`,
      ].join("\n"),
    );
    expect(spies.stderr()).toBe("");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("names an expired CA's state, an unconstrained one's mode and, under an EC P-256 one, the command that replaces it", async () => {
    mockEngine.proxyCaStatus.mockResolvedValue([
      primaryStatus({
        state: "expired",
        keyAlgorithm: "EC P-256",
        keyClass: "flagged",
        unconstrained: true,
      }),
    ]);

    await run(["status"]);

    const lines = spies.stdout().split("\n");
    expect(lines.slice(2, 7)).toEqual([
      "State             expired",
      "Algorithm         EC P-256",
      "Class             flagged",
      "Hosts             api.github.com",
      "Name constraints  none (unconstrained certificates)",
    ]);
    expect(lines.at(-1)).toBe("harpoc proxy ca init --force replaces it with ML-DSA-65");
  });

  it("--json prints the engine's records as one array, and no line beside it", async () => {
    const stored = [
      primaryStatus({ keyAlgorithm: "EC P-256", keyClass: "flagged" }),
      classicalStatus({ state: "not-served" }),
    ];
    mockEngine.proxyCaStatus.mockResolvedValue(stored);

    await run(["status", "--json"]);

    expect(JSON.parse(spies.stdout())).toEqual(stored);
    expect(spies.stderr()).toBe("");
  });

  it("refuses a vault without a CA CERT_NOT_CONFIGURED, exit 1", async () => {
    mockEngine.proxyCaStatus.mockResolvedValue([]);

    await expect(run(["status"])).rejects.toThrow("process.exit");

    expect(spies.exitSpy).toHaveBeenCalledWith(1);
    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [CERT_NOT_CONFIGURED] No Harpoc CA in this vault (secret://harpoc-ca); harpoc proxy ca init creates one",
      ],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("proxy ca export — the root", () => {
  it("prints the root PEM verbatim to stdout and destroys the engine", async () => {
    await run(["export"]);

    expect(writeSpy.mock.calls).toEqual([[ROOT_PEM]]);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.proxyCaStatus).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("--json prints the handle, the root PEM, its expiry and its fingerprint", async () => {
    await run(["export", "--json"]);

    expect(JSON.parse(spies.stdout())).toEqual({
      handle: "secret://harpoc-ca",
      certPem: ROOT_PEM,
      notAfter: ROOT_NOT_AFTER,
      fingerprint256: ROOT_FP,
    });
  });

  it("--out writes the root to the file and names it, its fingerprint and expiry on stderr", async () => {
    const out = join(dir, "harpoc-ca.pem");

    await run(["export", "--out", out]);

    expect(readFileSync(out, "utf8")).toBe(ROOT_PEM);
    expect(writeSpy).toHaveBeenCalledTimes(0);
    expect(spies.stderr()).toBe(
      `OK: Harpoc CA root written to ${out} (SHA-256 ${ROOT_FP}, until ${ROOT_NOT_AFTER_ISO})`,
    );
  });

  it.skipIf(process.platform === "win32")(
    "--out writes mode 0644 whatever the umask (POSIX; win32 inherits the directory's list)",
    async () => {
      const out = join(dir, "harpoc-ca.pem");
      const umask = process.umask(0o077);
      try {
        await run(["export", "--out", out]);
      } finally {
        process.umask(umask);
      }

      expect(statSync(out).mode & 0o777).toBe(0o644);
    },
  );

  it("--out replaces an existing regular file (the re-export after init --force)", async () => {
    const out = join(dir, "harpoc-ca.pem");
    writeFileSync(out, "an older certificate\n");

    await run(["export", "--out", out]);

    expect(readFileSync(out, "utf8")).toBe(ROOT_PEM);
  });

  it.each([
    {
      label: "an empty --out",
      out: () => "",
      line: () => "Error: [INVALID_INPUT] --out: empty path",
    },
    {
      label: "a flag taken as --out",
      out: () => "--json",
      line: () =>
        "Error: [INVALID_INPUT] --out: a flag, not a path (give a path that starts with a dash as ./-name)",
    },
    {
      label: "a missing directory",
      out: () => join(dir, "missing", "ca.pem"),
      line: () => `Error: [INVALID_INPUT] --out: no such directory: ${join(dir, "missing")}`,
    },
    {
      label: "a directory in place of the file",
      out: () => {
        mkdirSync(join(dir, "taken"));
        return join(dir, "taken");
      },
      line: () =>
        `Error: [INVALID_INPUT] --out: ${join(dir, "taken")} exists and is not a regular file`,
    },
  ])("refuses $label before the vault opens", async ({ out, line }) => {
    await expect(run(["export", "--out", out()])).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([[line()]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("refuses a vault without a CA CERT_NOT_CONFIGURED naming proxy ca init", async () => {
    mockEngine.proxyCaCertificate.mockResolvedValueOnce(null);

    await expect(run(["export"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [CERT_NOT_CONFIGURED] No Harpoc CA in this vault (secret://harpoc-ca); harpoc proxy ca init creates one",
      ],
    ]);
    expect(writeSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("proxy ca export --classical — the classical root", () => {
  const notServed = (state: string): string =>
    `Warning: the classical Harpoc CA's state is ${state}: the daemon does not serve this CA.`;

  it("prints the classical root, and no line beside it where the CA is live", async () => {
    await run(["export", "--classical"]);

    expect(mockEngine.proxyCaCertificate.mock.calls).toEqual([[{ classical: true }]]);
    expect(writeSpy.mock.calls).toEqual([[CLASSICAL_ROOT_PEM]]);
    expect(spies.stderr()).toBe("");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it.each(["expired", "not-served"] as const)(
    "prints the root of a CA that is %s after one line on stderr that names the state",
    async (state) => {
      mockEngine.proxyCaStatus.mockResolvedValue([primaryStatus(), classicalStatus({ state })]);

      await run(["export", "--classical"]);

      expect(spies.errorSpy.mock.calls).toEqual([[notServed(state)]]);
      expect(writeSpy.mock.calls).toEqual([[CLASSICAL_ROOT_PEM]]);
      expect(spies.errorSpy.mock.invocationCallOrder[0]).toBeLessThan(
        writeSpy.mock.invocationCallOrder[0] as number,
      );
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    },
  );

  it("does not take an expired primary for the classical CA", async () => {
    mockEngine.proxyCaStatus.mockResolvedValue([
      primaryStatus({ state: "expired" }),
      classicalStatus(),
    ]);

    await run(["export", "--classical"]);

    expect(spies.stderr()).toBe("");
  });

  it("--json keeps stdout to the object and the state's line on stderr", async () => {
    mockEngine.proxyCaStatus.mockResolvedValue([
      primaryStatus(),
      classicalStatus({ state: "expired" }),
    ]);

    await run(["export", "--classical", "--json"]);

    expect(JSON.parse(spies.stdout())).toEqual({
      handle: "secret://harpoc-ca-classical",
      certPem: CLASSICAL_ROOT_PEM,
      notAfter: ROOT_NOT_AFTER,
      fingerprint256: CLASSICAL_ROOT_FP,
    });
    expect(spies.stderr()).toBe(notServed("expired"));
  });

  it("--out writes the classical root and names it so", async () => {
    const out = join(dir, "harpoc-ca-classical.pem");

    await run(["export", "--classical", "--out", out]);

    expect(readFileSync(out, "utf8")).toBe(CLASSICAL_ROOT_PEM);
    expect(spies.stderr()).toBe(
      `OK: Classical Harpoc CA root written to ${out} (SHA-256 ${CLASSICAL_ROOT_FP}, until ${ROOT_NOT_AFTER_ISO})`,
    );
  });

  it("fails where the engine refuses the status, for either CA: nothing on stdout, no file", async () => {
    const out = join(dir, "harpoc-ca-classical.pem");
    mockEngine.proxyCaStatus.mockRejectedValue(
      VaultError.certInvalid("the Harpoc CA's stored certificate is not parseable"),
    );

    await expect(run(["export", "--classical"])).rejects.toThrow("process.exit");
    await expect(run(["export", "--classical", "--out", out])).rejects.toThrow("process.exit");

    const line =
      "Error: [CERT_INVALID] Certificate invalid: the Harpoc CA's stored certificate is not parseable";
    expect(spies.errorSpy.mock.calls).toEqual([[line], [line]]);
    expect(writeSpy).toHaveBeenCalledTimes(0);
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
    expect(existsSync(out)).toBe(false);
  });

  it("refuses a vault without one CERT_NOT_CONFIGURED naming proxy ca init --classical", async () => {
    mockEngine.proxyCaCertificate.mockResolvedValueOnce(null);

    await expect(run(["export", "--classical"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        "Error: [CERT_NOT_CONFIGURED] This vault serves no classical Harpoc CA (secret://harpoc-ca-classical): run harpoc proxy ca init --classical, with --force where harpoc proxy ca status shows a classical CA that is not served",
      ],
    ]);
    expect(writeSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.proxyCaStatus).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});
