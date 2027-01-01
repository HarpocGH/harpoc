import { createPrivateKey } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { VaultError } from "@harpoc/shared";

const { mockEngine } = vi.hoisted(() => ({
  mockEngine: {
    importCertificate: vi.fn(),
    verifyToken: vi.fn(),
    auditScopeRefusal: vi.fn(),
    destroy: vi.fn().mockResolvedValue(undefined),
  },
}));

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
}));

import { loadUnlockedEngine } from "../../utils/vault-loader.js";
import { registerCertCsrCommand } from "./csr.js";
import { buildCli, spyCli, tokenFixture, type CliSpies } from "../../__fixtures__/cli-harness.js";

let spies: CliSpies;
let stdoutSpy: MockInstance;

const run = buildCli(
  (program) => {
    const cert = program.command("cert").description("Manage certificate secrets");
    registerCertCsrCommand(cert);
  },
  ["cert"],
);

/** Everything process.stdout.write received, concatenated in call order. */
function stdoutText(): string {
  return stdoutSpy.mock.calls.map((call) => call[0] as string).join("");
}

beforeEach(() => {
  vi.clearAllMocks();

  vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
  mockEngine.importCertificate.mockResolvedValue({
    handle: "secret://web",
    secretId: "secret-id-1",
  });
  mockEngine.verifyToken.mockReturnValue(tokenFixture());

  spies = spyCli();
  stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});

afterEach(() => {
  spies.restore();
  stdoutSpy.mockRestore();
});

describe("cert csr", () => {
  it("prints a parseable CSR to stdout and stores it as a pending secret", async () => {
    await run(["csr", "web", "--subject", "example.com"]);

    const pem = stdoutText();
    expect(pem).toMatch(
      /^-----BEGIN CERTIFICATE REQUEST-----\n[\s\S]+-----END CERTIFICATE REQUEST-----\n$/,
    );
    const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    expect(Buffer.from(body, "base64").length).toBeGreaterThan(0);

    expect(mockEngine.importCertificate).toHaveBeenCalledWith(
      "web",
      expect.stringContaining("BEGIN PRIVATE KEY") as string,
      { csrPem: pem, subject: "CN=example.com" },
      undefined,
      undefined,
    );
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("never writes guidance to stdout — only the CSR PEM", async () => {
    await run(["csr", "web", "--subject", "example.com"]);

    const pem = stdoutText();
    expect(pem.trim().split("\n")[0]).toBe("-----BEGIN CERTIFICATE REQUEST-----");
    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("defaults to an EC key pair", async () => {
    await run(["csr", "web", "--subject", "example.com"]);

    const keyPem = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    const key = createPrivateKey(keyPem);
    expect(key.asymmetricKeyType).toBe("ec");
    expect(key.asymmetricKeyDetails?.namedCurve).toBe("secp384r1");
  });

  it("--algorithm rsa generates an RSA key pair", async () => {
    await run(["csr", "web", "--subject", "example.com", "--algorithm", "rsa"]);

    const keyPem = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    expect(createPrivateKey(keyPem).asymmetricKeyType).toBe("rsa");
  });

  it.each([
    { label: "alone", flags: [], type: "ml-dsa-65" },
    { label: "with --parameter-set 87", flags: ["--parameter-set", "87"], type: "ml-dsa-87" },
  ])("--algorithm ml-dsa $label generates an $type key pair", async ({ flags, type }) => {
    await run(["csr", "web", "--subject", "example.com", "--algorithm", "ml-dsa", ...flags]);

    const keyPem = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    expect(createPrivateKey(keyPem).asymmetricKeyType).toBe(type);
  });

  it.each([
    {
      label: "P-256",
      flags: ["--curve", "P-256"],
      warning: "Warning: EC P-256 is a flagged key type; the default is EC P-384.",
    },
    {
      label: "RSA 2048",
      flags: ["--algorithm", "rsa", "--bits", "2048"],
      warning: "Warning: RSA 2048 is a flagged key type; the default is RSA 3072.",
    },
    { label: "none for the default", flags: [], warning: undefined },
    { label: "none for rsa alone", flags: ["--algorithm", "rsa"], warning: undefined },
    { label: "none for ml-dsa", flags: ["--algorithm", "ml-dsa"], warning: undefined },
  ])(
    "a flagged choice prints one warning, on stderr, and the request is made: $label",
    async ({ flags, warning }) => {
      await run(["csr", "web", "--subject", "example.com", ...flags]);

      const success = "OK: CSR generated: secret://web (PENDING — awaiting the issued certificate)";
      expect(spies.errorSpy.mock.calls).toEqual(
        warning === undefined ? [[success]] : [[warning], [success]],
      );
      expect(mockEngine.importCertificate).toHaveBeenCalledTimes(1);
      expect(spies.logSpy).toHaveBeenCalledTimes(0);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    },
  );

  it("--bits maps onto the RSA modulus length", async () => {
    await run(["csr", "web", "--subject", "example.com", "--algorithm", "rsa", "--bits", "4096"]);

    const keyPem = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    const key = createPrivateKey(keyPem);
    expect(key.asymmetricKeyDetails?.modulusLength).toBe(4096);
  });

  it("--curve maps onto the EC named curve", async () => {
    await run(["csr", "web", "--subject", "example.com", "--curve", "P-256"]);

    const keyPem = mockEngine.importCertificate.mock.calls[0]?.[1] as string;
    const key = createPrivateKey(keyPem);
    expect(key.asymmetricKeyDetails?.namedCurve).toBe("prime256v1");
  });

  it("--sans forwards the DNS names into the CSR", async () => {
    await run([
      "csr",
      "web",
      "--subject",
      "example.com",
      "--sans",
      "api.example.com,www.example.com",
    ]);

    const pem = stdoutText();
    const der = Buffer.from(
      pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""),
      "base64",
    ).toString("latin1");
    expect(der).toContain("api.example.com");
    expect(der).toContain("www.example.com");
  });

  it("forwards --project", async () => {
    await run(["csr", "web", "--subject", "example.com", "--project", "team-a"]);

    expect(mockEngine.importCertificate).toHaveBeenCalledWith(
      "web",
      expect.any(String),
      expect.objectContaining({ subject: "CN=example.com" }),
      "team-a",
      undefined,
    );
  });

  it("--json prints the handle and the CSR PEM instead of writing to stdout", async () => {
    await run(["csr", "web", "--subject", "example.com", "--json"]);

    expect(stdoutSpy).toHaveBeenCalledTimes(0);
    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual({
      handle: "secret://web",
      csrPem: expect.stringContaining("BEGIN CERTIFICATE REQUEST") as string,
    });
  });

  it("an invalid --algorithm is refused before the vault opens", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--algorithm", "dsa"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid algorithm"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("an invalid --bits is refused before the vault opens", async () => {
    await expect(run(["csr", "web", "--subject", "example.com", "--bits", "1024"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid bits"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it.each(["0x800", "0xC00", "3072.0", " 3072", "+3072", "3072e0"])(
    "--bits %j is refused before the vault opens",
    async (bits) => {
      await expect(
        run(["csr", "web", "--subject", "example.com", "--algorithm", "rsa", "--bits", bits]),
      ).rejects.toThrow("process.exit");

      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] Invalid bits "${bits}". Must be one of: 2048, 3072, 4096.`],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(stdoutSpy).toHaveBeenCalledTimes(0);
    },
  );

  it("an invalid --curve is refused before the vault opens", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--curve", "P-512"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Invalid curve"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a trailing comma in --sans is refused before the vault opens", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--sans", "a.example,"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--sans requires"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("an IPv6 zone id in --sans is refused before the vault opens", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--sans", "fe80::1%eth0"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("zone id"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("the --sans refusal renders the INVALID_INPUT envelope under --json", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--sans", "fe80::1%eth0", "--json"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('"error":"INVALID_INPUT"'));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--bits under the default (ec) algorithm is refused rather than silently dropped", async () => {
    await expect(run(["csr", "web", "--subject", "example.com", "--bits", "4096"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--bits only applies with --algorithm rsa."),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("--algorithm ec --bits is refused rather than silently dropped", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--algorithm", "ec", "--bits", "2048"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--bits only applies with --algorithm rsa."),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--algorithm rsa --curve is refused rather than silently dropped", async () => {
    await expect(
      run(["csr", "web", "--subject", "example.com", "--algorithm", "rsa", "--curve", "P-384"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--curve only applies with --algorithm ec."),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it.each([
    {
      label: "an invalid --algorithm",
      flags: ["--algorithm", "dsa"],
      message: 'Invalid algorithm "dsa". Must be one of: rsa, ec, ml-dsa.',
    },
    {
      label: "an invalid --bits",
      flags: ["--bits", "1024"],
      message: 'Invalid bits "1024". Must be one of: 2048, 3072, 4096.',
    },
    {
      label: "an invalid --curve",
      flags: ["--curve", "P-512"],
      message: 'Invalid curve "P-512". Must be one of: P-256, P-384.',
    },
    {
      label: "an invalid --parameter-set",
      flags: ["--algorithm", "ml-dsa", "--parameter-set", "66"],
      message: 'Invalid parameter set "66". Must be one of: 44, 65, 87.',
    },
    {
      label: "--parameter-set under the default (ec) algorithm",
      flags: ["--parameter-set", "65"],
      message: "--parameter-set only applies with --algorithm ml-dsa.",
    },
    {
      label: "--bits under the default (ec) algorithm",
      flags: ["--bits", "4096"],
      message: "--bits only applies with --algorithm rsa.",
    },
    {
      label: "--curve under --algorithm rsa",
      flags: ["--algorithm", "rsa", "--curve", "P-384"],
      message: "--curve only applies with --algorithm ec.",
    },
  ])("refuses $label as an INVALID_INPUT envelope under --json", async ({ flags, message }) => {
    await expect(
      run(["csr", "web", "--subject", "example.com", ...flags, "--json"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message })],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("a missing --subject is refused by commander", async () => {
    await expect(run(["csr", "web"])).rejects.toThrow(/required option '--subject/);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a sealed vault fails before any key material is generated", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());

    await expect(run(["csr", "web", "--subject", "example.com"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Vault is locked"));
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
  });

  it("a token without 'create' is refused before any key material is generated", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await expect(
      run(["csr", "web", "--subject", "example.com", "--token", "jwt-value"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Token lacks permission: create"),
    );
    expect(mockEngine.importCertificate).toHaveBeenCalledTimes(0);
    expect(stdoutSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("a token with 'create' generates the CSR and attributes the audit rows to its principal", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run(["csr", "web", "--subject", "example.com", "--token", "jwt-value"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    expect(mockEngine.importCertificate.mock.calls[0]?.[4]).toEqual({
      principal_type: "agent",
      principal_id: "agent-1",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      interface: "cli",
    });
  });

  it("passes no caller on the trusted local path, keeping the rows NULL-principal", async () => {
    await run(["csr", "web", "--subject", "example.com"]);

    expect(mockEngine.importCertificate.mock.calls[0]?.[4]).toBeUndefined();
  });

  it("an ambient HARPOC_TOKEN is honoured when --token is absent", async () => {
    process.env.HARPOC_TOKEN = "ambient-jwt";
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run(["csr", "web", "--subject", "example.com"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("ambient-jwt");
  });
});
