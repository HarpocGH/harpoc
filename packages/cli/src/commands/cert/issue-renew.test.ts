import { Command } from "commander";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuditEventType, VaultError } from "@harpoc/shared";
import type { CertificateStatus } from "@harpoc/shared";
import type {
  IssuedCertificate,
  IssueOptions,
  RekeyedCertificate,
  RekeyOptions,
  RenewOptions,
} from "@harpoc/cert-manager";

const {
  mockEngine,
  mockCertManager,
  mockIssueWithAcme,
  mockRenewCertificate,
  mockRekeyCertificate,
  mockPromptHidden,
} = vi.hoisted(() => {
  const issueWithAcme = vi.fn();
  const renewCertificate = vi.fn();
  const rekeyCertificate = vi.fn();
  return {
    mockEngine: {
      verifyToken: vi.fn(),
      auditScopeRefusal: vi.fn(),
      destroy: vi.fn().mockResolvedValue(undefined),
    },
    mockIssueWithAcme: issueWithAcme,
    mockRenewCertificate: renewCertificate,
    mockRekeyCertificate: rekeyCertificate,
    mockCertManager: vi.fn(function () {
      return { issueWithAcme, renewCertificate, rekeyCertificate };
    }),
    mockPromptHidden: vi.fn(),
  };
});

vi.mock("../../utils/vault-loader.js", () => ({
  resolveVaultDir: vi.fn().mockReturnValue("/mock/.harpoc"),
  loadUnlockedEngine: vi.fn().mockResolvedValue(mockEngine),
  resolveSecretId: vi.fn().mockResolvedValue("secret-id-1"),
}));

// The manager is mocked at the module boundary here, unlike the import/csr
// suites: `issueWithAcme`, `renewCertificate` and `rekeyCertificate` talk to a live ACME CA and
// bind a challenge responder to a port. What this suite pins is the command
// wiring — option parsing, token scope, caller threading, output — not the
// protocol, which cert-manager's own suite covers.
vi.mock("@harpoc/cert-manager", () => ({ CertManager: mockCertManager }));

vi.mock("../../utils/prompt.js", () => ({ promptHidden: mockPromptHidden }));

import { loadUnlockedEngine, resolveSecretId } from "../../utils/vault-loader.js";
import { registerCertIssueCommand } from "./issue.js";
import { registerCertRenewCommand } from "./renew.js";
import { buildCli, spyCli, tokenFixture, type CliSpies } from "../../__fixtures__/cli-harness.js";

const STATUS: CertificateStatus = {
  secret_id: "secret-id-1",
  subject: "CN=example.com",
  issuer: "CN=Fake LE Intermediate X1",
  not_before: 1_787_000_000_000,
  not_after: 2_102_000_000_000,
  auto_renew: true,
  renewal_status: "ok",
  key_algorithm: "EC P-384",
  key_class: "classical",
};

const ISSUED: IssuedCertificate = {
  handle: "secret://web",
  secretId: "secret-id-1",
  status: STATUS,
  accountKeyAlgorithm: "EC P-384",
};

const REKEYED: RekeyedCertificate = { status: STATUS, accountKeyAlgorithm: "EC P-384" };

let spies: CliSpies;

const run = buildCli(
  (program) => {
    const cert = program.command("cert").description("Manage certificate secrets");
    registerCertIssueCommand(cert);
    registerCertRenewCommand(cert);
  },
  ["cert"],
);

/** vitest's stdin is not a TTY; every --dns case decides explicitly. */
function stubStdinTty(value: boolean | undefined): () => void {
  const saved = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
  Object.defineProperty(process.stdin, "isTTY", {
    value,
    configurable: true,
    writable: true,
  });
  return () => {
    if (saved) Object.defineProperty(process.stdin, "isTTY", saved);
    else Reflect.deleteProperty(process.stdin, "isTTY");
  };
}

let restoreTty: () => void = () => {};

/** The IssueOptions object the command handed the manager. */
function issueOptions(): IssueOptions {
  return mockIssueWithAcme.mock.calls[0]?.[1] as IssueOptions;
}

/** The RenewOptions object the command handed the manager. */
function renewOptions(): RenewOptions {
  return mockRenewCertificate.mock.calls[0]?.[1] as RenewOptions;
}

/** The RekeyOptions object the command handed the manager. */
function rekeyOptions(): RekeyOptions {
  return mockRekeyCertificate.mock.calls[0]?.[1] as RekeyOptions;
}

beforeEach(() => {
  vi.clearAllMocks();

  vi.mocked(loadUnlockedEngine).mockResolvedValue(mockEngine as never);
  vi.mocked(resolveSecretId).mockResolvedValue("secret-id-1");
  mockIssueWithAcme.mockResolvedValue(ISSUED);
  mockRenewCertificate.mockResolvedValue(STATUS);
  mockRekeyCertificate.mockResolvedValue(REKEYED);
  mockEngine.verifyToken.mockReturnValue(tokenFixture());
  mockPromptHidden.mockResolvedValue("");

  spies = spyCli();
  restoreTty = stubStdinTty(true);
});

afterEach(() => {
  restoreTty();
  spies.restore();
});

describe("cert issue", () => {
  it("issues over ACME and prints the handle and certificate summary", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com"]);

    expect(mockCertManager).toHaveBeenCalledWith(mockEngine);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(1);
    expect(mockIssueWithAcme.mock.calls[0]?.[0]).toBe("web");

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain("secret://web");
    expect(printed).toContain("CN=example.com");
    expect(printed).toContain("ok");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("forwards the domain list, email and the issuance defaults", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com, www.example.com ,api.example.com",
      "--email",
      "ops@example.com",
    ]);

    const opts = issueOptions();
    expect(opts.domains).toEqual(["example.com", "www.example.com", "api.example.com"]);
    expect(opts.email).toBe("ops@example.com");
    expect(opts.staging).toBe(false);
    expect(opts.autoRenew).toBe(false);
    expect(opts.renewBeforeDays).toBe(30);
    expect(opts.httpPort).toBeUndefined();
    expect(opts.dns01).toBeUndefined();
    expect(opts.project).toBeUndefined();
    expect(opts.algorithm).toBe("ec");
    expect(opts.modulusLength).toBeUndefined();
    expect(opts.namedCurve).toBeUndefined();
    expect(opts.accountKey).toBe("p-384");
  });

  it("--algorithm ec forwards the EC selection", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--algorithm",
      "ec",
    ]);

    expect(issueOptions().algorithm).toBe("ec");
  });

  it("--curve forwards the named curve alongside --algorithm ec", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--algorithm",
      "ec",
      "--curve",
      "P-384",
    ]);

    const opts = issueOptions();
    expect(opts.algorithm).toBe("ec");
    expect(opts.namedCurve).toBe("P-384");
    expect(opts.modulusLength).toBeUndefined();
  });

  it("--bits forwards the modulus length with --algorithm rsa", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--algorithm",
      "rsa",
      "--bits",
      "4096",
    ]);

    const opts = issueOptions();
    expect(opts.algorithm).toBe("rsa");
    expect(opts.modulusLength).toBe(4096);
    expect(opts.namedCurve).toBeUndefined();
  });

  it("--bits under the default (ec) algorithm is refused rather than silently dropped", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--bits",
        "4096",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--bits only applies with --algorithm rsa."),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("--curve under the default (ec) algorithm is accepted", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--curve",
      "P-384",
    ]);
    const opts = issueOptions();
    expect(opts.algorithm).toBe("ec");
    expect(opts.namedCurve).toBe("P-384");
    expect(opts.modulusLength).toBeUndefined();
  });

  it.each([
    {
      label: "P-256",
      flags: ["--curve", "P-256"],
      warnings: [["Warning: EC P-256 is a flagged key type; the default is EC P-384."]],
    },
    {
      label: "RSA 2048",
      flags: ["--algorithm", "rsa", "--bits", "2048"],
      warnings: [["Warning: RSA 2048 is a flagged key type; the default is RSA 3072."]],
    },
    { label: "none for the default", flags: [], warnings: [] },
  ])(
    "a flagged choice prints one warning, on stderr, and the certificate is issued: $label",
    async ({ flags, warnings }) => {
      await run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        ...flags,
      ]);

      expect(spies.errorSpy.mock.calls).toEqual(warnings);
      expect(mockIssueWithAcme).toHaveBeenCalledTimes(1);
      expect(spies.exitSpy).toHaveBeenCalledTimes(0);
    },
  );

  it.each(["p-384", "ml-dsa-44"])("--account-key takes %s", async (accountKey) => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--account-key",
      accountKey,
    ]);

    expect(issueOptions().accountKey).toBe(accountKey);
    expect(issueOptions().algorithm).toBe("ec");
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it.each(["P-384", "p-256", "ml-dsa", "ml-dsa-65", "toString", ""])(
    "--account-key %j is refused before the vault opens",
    async (accountKey) => {
      await expect(
        run([
          "issue",
          "web",
          "--domains",
          "example.com",
          "--email",
          "ops@example.com",
          "--curve",
          "P-256",
          "--account-key",
          accountKey,
        ]),
      ).rejects.toThrow("process.exit");

      expect(spies.errorSpy.mock.calls).toEqual([
        [
          `Error: [INVALID_INPUT] Invalid account key "${accountKey}". Must be one of: p-384, ml-dsa-44.`,
        ],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
    },
  );

  it.each([
    {
      label: "one line where the account has another key than the one asked for",
      flags: ["--account-key", "ml-dsa-44"],
      got: "EC P-384",
      warnings: [["Warning: the CA refused an ML-DSA-44 account key; the account uses EC P-384."]],
    },
    {
      label: "none where the account has the ML-DSA-44 key",
      flags: ["--account-key", "ml-dsa-44"],
      got: "ML-DSA-44",
      warnings: [],
    },
    { label: "none for the default", flags: [], got: "EC P-384", warnings: [] },
  ])("a retry is told on stderr: $label", async ({ flags, got, warnings }) => {
    const args = ["issue", "web", "--domains", "example.com", "--email", "ops@example.com"];
    const issued = { ...ISSUED, accountKeyAlgorithm: got };
    mockIssueWithAcme.mockResolvedValue(issued);

    await run([...args, ...flags]);

    expect(spies.errorSpy.mock.calls).toEqual(warnings);
    const lines = spies.logSpy.mock.calls.map(([line]) => String(line));
    expect(lines.map((line) => line.split("  ")[0])).toEqual([
      "Handle",
      "Subject",
      "Not after",
      "Renewal status",
    ]);

    spies.errorSpy.mockClear();
    spies.logSpy.mockClear();
    await run([...args, ...flags, "--json"]);

    expect(spies.errorSpy.mock.calls).toEqual(warnings);
    expect(spies.logSpy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(spies.logSpy.mock.calls[0]?.[0]))).toEqual(issued);
  });

  it("the help offers neither ml-dsa for the certificate's key nor --parameter-set", () => {
    const cert = new Command("cert");
    registerCertIssueCommand(cert);
    const help = cert.commands.find((command) => command.name() === "issue")?.helpInformation();

    expect(help).toContain("--algorithm <rsa|ec> ");
    expect(help).toContain("--curve <P-256|P-384> ");
    expect(help).toContain("--account-key <p-384|ml-dsa-44> ");
    expect(help).not.toContain("--parameter-set");
    expect(help).not.toMatch(/ml-dsa(?!-44)/);
  });

  it.each([
    { label: "alone", flags: ["--algorithm", "ml-dsa"] },
    {
      label: "with a parameter set",
      flags: ["--algorithm", "ml-dsa", "--parameter-set", "65"],
    },
    { label: "with --bits", flags: ["--algorithm", "ml-dsa", "--bits", "4096"] },
    { label: "a parameter set alone", flags: ["--parameter-set", "65"] },
    { label: "an unlisted parameter set", flags: ["--parameter-set", "66"] },
    { label: "a parameter set for rsa", flags: ["--algorithm", "rsa", "--parameter-set", "65"] },
    {
      label: "a parameter set for an unknown algorithm",
      flags: ["--algorithm", "nonsense", "--parameter-set", "65"],
    },
  ])("cert issue refuses ml-dsa before the vault opens: $label", async ({ flags }) => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        ...flags,
        "--json",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [
        JSON.stringify({
          error: "INVALID_INPUT",
          message:
            "cert issue cannot use --algorithm ml-dsa: no public CA certifies such a key (cert csr makes a request for a private CA)",
        }),
      ],
    ]);
    expect(spies.exitSpy.mock.calls).toEqual([[1]]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("an invalid --algorithm is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--algorithm",
        "nonsense",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      ['Error: [INVALID_INPUT] Invalid algorithm "nonsense". Must be one of: rsa, ec.'],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("an invalid --bits is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--bits",
        "1024",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('Invalid bits "1024"'));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it.each(["0x800", "0xC00", "3072.0", " 3072", "+3072", "3072e0"])(
    "--bits %j is refused before the vault opens",
    async (bits) => {
      await expect(
        run([
          "issue",
          "web",
          "--domains",
          "example.com",
          "--email",
          "ops@example.com",
          "--algorithm",
          "rsa",
          "--bits",
          bits,
        ]),
      ).rejects.toThrow("process.exit");

      expect(spies.errorSpy.mock.calls).toEqual([
        [`Error: [INVALID_INPUT] Invalid bits "${bits}". Must be one of: 2048, 3072, 4096.`],
      ]);
      expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
      expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
    },
  );

  it("an invalid --curve is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--algorithm",
        "ec",
        "--curve",
        "P-521",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('Invalid curve "P-521"'));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("forwards --staging, --http-port, --auto-renew, --renew-before-days and --project", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--staging",
      "--http-port",
      "8080",
      "--auto-renew",
      "--renew-before-days",
      "14",
      "--project",
      "team-a",
    ]);

    const opts = issueOptions();
    expect(opts.staging).toBe(true);
    expect(opts.httpPort).toBe(8080);
    expect(opts.autoRenew).toBe(true);
    expect(opts.renewBeforeDays).toBe(14);
    expect(opts.project).toBe("team-a");
  });

  it("--pq-key-exchange reaches the manager, false without it", async () => {
    const line = ["issue", "web", "--domains", "example.com", "--email", "ops@example.com"];

    await run([...line, "--pq-key-exchange"]);
    await run(line);

    expect(
      mockIssueWithAcme.mock.calls.map((call) => (call[1] as IssueOptions).pqKeyExchange),
    ).toEqual([true, false]);
  });

  it("renders the validity window as a formatted timestamp, not epoch millis", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com"]);

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain(new Date(STATUS.not_after as number).toISOString().slice(0, 10));
    expect(printed).not.toContain(String(STATUS.not_after));
  });

  it("--json prints the exact issuance result, accountKeyAlgorithm in it", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com", "--json"]);

    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual(ISSUED);
  });

  it("--dns supplies a callback that prints the TXT record to stderr and waits for Enter", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com", "--dns"]);

    const dns01 = issueOptions().dns01;
    expect(typeof dns01).toBe("function");

    spies.errorSpy.mockClear();
    await dns01?.("example.com", "txt-value");

    const written = spies.errorSpy.mock.calls.flat().join("\n");
    expect(written).toContain("_acme-challenge.example.com TXT txt-value");
    // The stdin wait is what makes dns-01 interactive: without it the command
    // would tell the CA to validate a record nobody has published yet.
    expect(mockPromptHidden).toHaveBeenCalledTimes(1);
  });

  it("the dns-01 TXT record never reaches stdout", async () => {
    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--dns",
      "--json",
    ]);

    spies.logSpy.mockClear();
    await issueOptions().dns01?.("example.com", "txt-value");

    expect(spies.logSpy).toHaveBeenCalledTimes(0);
  });

  it("--dns paired with --http-port is refused rather than silently dropping the port", async () => {
    // dns-01 never starts the http-01 responder, so the port would be dead
    // configuration — the same silent-drop the csr --bits/--curve check rules out.
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--dns",
        "--http-port",
        "8080",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--http-port only applies to the http-01 challenge"),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("--dns is refused on a non-TTY stdin before the vault opens", async () => {
    restoreTty();
    restoreTty = stubStdinTty(undefined);
    await expect(
      run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com", "--dns"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("--dns needs an interactive terminal"),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("--dns on a non-TTY stdin reports INVALID_INPUT under --json, as does the --http-port pairing", async () => {
    restoreTty();
    restoreTty = stubStdinTty(false);
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--dns",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('"error":"INVALID_INPUT"'));

    spies.errorSpy.mockClear();
    restoreTty();
    restoreTty = stubStdinTty(true);
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--dns",
        "--http-port",
        "8080",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");
    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('"error":"INVALID_INPUT"'));
  });

  it("a missing --domains is refused by commander before the vault opens", async () => {
    await expect(run(["issue", "web", "--email", "ops@example.com"])).rejects.toThrow(
      /required option '--domains/,
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("a missing --email is refused by commander before the vault opens", async () => {
    await expect(run(["issue", "web", "--domains", "example.com"])).rejects.toThrow(
      /required option '--email/,
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty --domains is refused before the vault opens", async () => {
    await expect(
      run(["issue", "web", "--domains", "", "--email", "ops@example.com"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--domains requires"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty entry in --domains is refused rather than silently dropped", async () => {
    await expect(
      run(["issue", "web", "--domains", "example.com,", "--email", "ops@example.com"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--domains requires"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("an empty --email is refused before the vault opens", async () => {
    await expect(
      run(["issue", "web", "--domains", "example.com", "--email", "  "]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("--email requires"));
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a non-integer --http-port is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--http-port",
        "80.5",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid http-port "80.5"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a non-integer --http-port under --json is refused as an INVALID_INPUT envelope before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--http-port",
        "80.5",
        "--json",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining('"error":"INVALID_INPUT"'));
    const envelope = JSON.parse(String(spies.errorSpy.mock.calls[0]?.[0])) as { message: string };
    expect(envelope.message).toBe('Invalid http-port "80.5". Must be 1-65535.');
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("forwards the email trimmed", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", " ops@example.com "]);

    expect(issueOptions().email).toBe("ops@example.com");
  });

  it("an out-of-range --renew-before-days is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--renew-before-days",
        "4000",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid renew-before-days "4000"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("--renew-before-days above the engine's 365 ceiling is refused before the vault opens", async () => {
    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--renew-before-days",
        "366",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid renew-before-days "366"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
  });

  it("a sealed vault fails before any ACME traffic", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());

    await expect(
      run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com"]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Vault is locked"));
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
  });

  it("a token without 'create' is refused before any ACME traffic", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await expect(
      run([
        "issue",
        "web",
        "--domains",
        "example.com",
        "--email",
        "ops@example.com",
        "--token",
        "jwt-value",
      ]),
    ).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Token lacks permission: create"),
    );
    expect(mockIssueWithAcme).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("a token with 'create' issues and attributes the audit rows to its principal", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run([
      "issue",
      "web",
      "--domains",
      "example.com",
      "--email",
      "ops@example.com",
      "--token",
      "jwt-value",
    ]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    expect(issueOptions().caller).toEqual({
      principal_type: "agent",
      principal_id: "agent-1",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      interface: "cli",
    });
  });

  it("passes no caller on the trusted local path, keeping the rows NULL-principal", async () => {
    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com"]);

    expect(issueOptions().caller).toBeUndefined();
  });

  it("an ambient HARPOC_TOKEN is honoured when --token is absent", async () => {
    process.env.HARPOC_TOKEN = "ambient-jwt";
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["create"] }));

    await run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("ambient-jwt");
  });

  it("--json renders a manager refusal as a JSON error envelope", async () => {
    mockIssueWithAcme.mockRejectedValue(
      VaultError.certAcmeFailed("order finished with status invalid"),
    );

    await expect(
      run(["issue", "web", "--domains", "example.com", "--email", "ops@example.com", "--json"]),
    ).rejects.toThrow("process.exit");

    const envelope = JSON.parse(spies.errorSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(envelope.error).toBe("CERT_ACME_FAILED");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("cert renew", () => {
  it("resolves the handle to a secret id and prints the refreshed status", async () => {
    await run(["renew", "secret://web"]);

    expect(resolveSecretId).toHaveBeenCalledWith(
      mockEngine,
      "secret://web",
      undefined,
      AuditEventType.CERT_RENEW,
    );
    expect(mockCertManager).toHaveBeenCalledWith(mockEngine);
    expect(mockRenewCertificate.mock.calls[0]?.[0]).toBe("secret-id-1");

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain("secret://web");
    expect(printed).toContain("CN=example.com");
    expect(printed).toContain("ok");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
    expect(spies.exitSpy).toHaveBeenCalledTimes(0);
  });

  it("renders the validity window as a formatted timestamp, not epoch millis", async () => {
    await run(["renew", "secret://web"]);

    const printed = spies.logSpy.mock.calls.flat().join("\n");
    expect(printed).toContain(new Date(STATUS.not_after as number).toISOString().slice(0, 10));
    expect(printed).not.toContain(String(STATUS.not_after));
  });

  it("--json prints the exact refreshed CertificateStatus", async () => {
    await run(["renew", "secret://web", "--json"]);

    const printed = JSON.parse(spies.logSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(printed).toEqual(STATUS);
  });

  it("forwards --http-port to the challenge responder", async () => {
    await run(["renew", "secret://web", "--http-port", "8080"]);

    expect(renewOptions().httpPort).toBe(8080);
  });

  it("a non-integer --http-port is refused before the vault opens", async () => {
    await expect(run(["renew", "secret://web", "--http-port", "eighty"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining('Invalid http-port "eighty"'),
    );
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockRenewCertificate).toHaveBeenCalledTimes(0);
  });

  it("a token with 'rotate' renews and threads the caller into the manager", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["rotate"] }));

    await run(["renew", "secret://web", "--token", "jwt-value"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("jwt-value");
    // Threading the caller is what makes the engine apply per-secret access
    // policies to the renewal reads and the write.
    expect(renewOptions().caller).toEqual({
      principal_type: "agent",
      principal_id: "agent-1",
      token_id: "jti-1",
      token_expires_at: 2_000_000_000_000,
      interface: "cli",
    });
    expect(renewOptions().handle).toBe("secret://web");
  });

  it("a read-only token is denied with ACCESS_DENIED before the renewal runs", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["read"] }));

    await expect(run(["renew", "secret://web", "--token", "jwt-value"])).rejects.toThrow(
      "process.exit",
    );

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("ACCESS_DENIED"));
    expect(spies.errorSpy).toHaveBeenCalledWith(
      expect.stringContaining("Token lacks permission: rotate"),
    );
    expect(mockRenewCertificate).toHaveBeenCalledTimes(0);
    expect(resolveSecretId).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("passes no caller on the trusted local path", async () => {
    await run(["renew", "secret://web"]);

    expect(renewOptions().caller).toBeUndefined();
    expect(renewOptions().handle).toBe("secret://web");
  });

  it("an ambient HARPOC_TOKEN is honoured when --token is absent", async () => {
    process.env.HARPOC_TOKEN = "ambient-jwt";
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["rotate"] }));

    await run(["renew", "secret://web"]);

    expect(mockEngine.verifyToken).toHaveBeenCalledWith("ambient-jwt");
  });

  it("a sealed vault fails before any ACME traffic", async () => {
    vi.mocked(loadUnlockedEngine).mockRejectedValueOnce(VaultError.vaultLocked());

    await expect(run(["renew", "secret://web"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy).toHaveBeenCalledWith(expect.stringContaining("Vault is locked"));
    expect(mockRenewCertificate).toHaveBeenCalledTimes(0);
  });

  it("--json renders a manager refusal as a JSON error envelope", async () => {
    mockRenewCertificate.mockRejectedValue(
      VaultError.certAcmeFailed("no ACME account for this certificate"),
    );

    await expect(run(["renew", "secret://web", "--json"])).rejects.toThrow("process.exit");

    const envelope = JSON.parse(spies.errorSpy.mock.calls[0]?.[0] as string) as Record<
      string,
      unknown
    >;
    expect(envelope.error).toBe("CERT_ACME_FAILED");
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });
});

describe("cert renew --rekey", () => {
  const REKEY = ["renew", "secret://web", "--rekey", "--email", "ops@example.com"];

  it("hands the manager the contact and the defaults, and prints the refreshed status", async () => {
    await run(REKEY);

    expect(resolveSecretId).toHaveBeenCalledWith(
      mockEngine,
      "secret://web",
      undefined,
      AuditEventType.CERT_RENEW,
    );
    expect(mockRekeyCertificate.mock.calls).toEqual([
      [
        "secret-id-1",
        {
          email: "ops@example.com",
          httpPort: undefined,
          dns01: undefined,
          algorithm: "ec",
          modulusLength: undefined,
          namedCurve: undefined,
          accountKey: "p-384",
          caller: undefined,
          handle: "secret://web",
        },
      ],
    ]);
    expect(mockRenewCertificate).toHaveBeenCalledTimes(0);
    const lines = spies.logSpy.mock.calls.map(([line]) => String(line));
    expect(lines.map((line) => line.split("  ")[0])).toEqual([
      "Handle",
      "Subject",
      "Not after",
      "Renewal status",
    ]);
    expect(spies.errorSpy).toHaveBeenCalledTimes(0);
    expect(mockEngine.destroy).toHaveBeenCalledTimes(1);
  });

  it("forwards the key's algorithm and size, the account key, the port and the trimmed email", async () => {
    await run([
      "renew",
      "secret://web",
      "--rekey",
      "--email",
      " ops@example.com ",
      "--algorithm",
      "rsa",
      "--bits",
      "4096",
      "--account-key",
      "ml-dsa-44",
      "--http-port",
      "8080",
    ]);

    expect(rekeyOptions()).toMatchObject({
      email: "ops@example.com",
      algorithm: "rsa",
      modulusLength: 4096,
      accountKey: "ml-dsa-44",
      httpPort: 8080,
      dns01: undefined,
    });
  });

  it("--curve goes with the default algorithm, and a flagged one prints one warning", async () => {
    await run([...REKEY, "--curve", "P-256"]);

    expect(rekeyOptions()).toMatchObject({ algorithm: "ec", namedCurve: "P-256" });
    expect(spies.errorSpy.mock.calls).toEqual([
      ["Warning: EC P-256 is a flagged key type; the default is EC P-384."],
    ]);
  });

  it("--dns supplies the callback of cert issue, which prints the TXT record and waits", async () => {
    await run([...REKEY, "--dns"]);

    await rekeyOptions().dns01?.("example.com", "txt-value");

    expect(spies.errorSpy.mock.calls).toEqual([["_acme-challenge.example.com TXT txt-value"]]);
    expect(mockPromptHidden).toHaveBeenCalledTimes(1);
  });

  it("--json prints the manager's result, and a retried account key is told on stderr", async () => {
    mockRekeyCertificate.mockResolvedValue({ ...REKEYED, accountKeyAlgorithm: "EC P-384" });

    await run([...REKEY, "--account-key", "ml-dsa-44", "--json"]);

    expect(spies.errorSpy.mock.calls).toEqual([
      ["Warning: the CA refused an ML-DSA-44 account key; the account uses EC P-384."],
    ]);
    expect(spies.logSpy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(spies.logSpy.mock.calls[0]?.[0]))).toEqual(REKEYED);
  });

  it("a token with 'rotate' re-keys and threads the caller into the manager", async () => {
    mockEngine.verifyToken.mockReturnValue(tokenFixture({ scope: ["rotate"] }));

    await run([...REKEY, "--token", "jwt-value"]);

    expect(rekeyOptions()).toMatchObject({
      caller: { principal_type: "agent", principal_id: "agent-1", interface: "cli" },
      handle: "secret://web",
    });
  });

  async function refusedBeforeTheVault(args: string[], message: string): Promise<void> {
    await expect(run([...args, "--json"])).rejects.toThrow("process.exit");

    expect(spies.errorSpy.mock.calls).toEqual([
      [JSON.stringify({ error: "INVALID_INPUT", message })],
    ]);
    expect(loadUnlockedEngine).toHaveBeenCalledTimes(0);
    expect(mockRekeyCertificate).toHaveBeenCalledTimes(0);
    expect(mockRenewCertificate).toHaveBeenCalledTimes(0);
  }

  it.each([
    ["--email", "ops@example.com"],
    ["--dns"],
    ["--algorithm", "ec"],
    ["--bits", "3072"],
    ["--curve", "P-384"],
    ["--account-key", "p-384"],
  ])("%s without --rekey is refused before the vault opens", async (...flags) => {
    await refusedBeforeTheVault(
      ["renew", "secret://web", ...flags],
      `${flags[0]} only applies with --rekey.`,
    );
  });

  it.each([
    [
      "no --email",
      ["renew", "secret://web", "--rekey"],
      "--rekey requires --email: it registers a new ACME account, which takes a contact address.",
    ],
    [
      "a blank --email",
      ["renew", "secret://web", "--rekey", "--email", " "],
      "--email requires a contact email address for the ACME account.",
    ],
    [
      "--algorithm ml-dsa",
      [...REKEY, "--algorithm", "ml-dsa"],
      "cert renew --rekey cannot use --algorithm ml-dsa: no public CA certifies such a key (cert csr makes a request for a private CA)",
    ],
    [
      "an unknown --algorithm",
      [...REKEY, "--algorithm", "nonsense"],
      'Invalid algorithm "nonsense". Must be one of: rsa, ec.',
    ],
    [
      "--bits under the default algorithm",
      [...REKEY, "--bits", "4096"],
      "--bits only applies with --algorithm rsa.",
    ],
    [
      "an unknown --account-key",
      [...REKEY, "--account-key", "p-256", "--curve", "P-256"],
      'Invalid account key "p-256". Must be one of: p-384, ml-dsa-44.',
    ],
    [
      "--dns with --http-port",
      [...REKEY, "--dns", "--http-port", "8080"],
      "--http-port only applies to the http-01 challenge; it has no effect with --dns.",
    ],
    [
      "a --http-port that is none",
      [...REKEY, "--http-port", "eighty"],
      'Invalid http-port "eighty". Must be 1-65535.',
    ],
  ])("--rekey with %s is refused before the vault opens", async (_label, args, message) => {
    await refusedBeforeTheVault(args, message);
  });

  it("--dns without a terminal is refused before the vault opens", async () => {
    restoreTty();
    restoreTty = stubStdinTty(undefined);

    await refusedBeforeTheVault(
      [...REKEY, "--dns"],
      "--dns needs an interactive terminal: the dns-01 challenge waits for you to publish the TXT record, and a piped or closed stdin would answer that prompt at once and burn a validation against the CA's rate limit",
    );
  });

  it("the help ties each new option to --rekey, names its default and offers no ml-dsa", () => {
    const cert = new Command("cert");
    registerCertRenewCommand(cert);
    const renew = cert.commands.find((command) => command.name() === "renew");
    const help = renew?.helpInformation().replace(/\s+/g, " ") ?? "";

    expect(help).toContain("--algorithm <rsa|ec> With --rekey: ");
    expect(help).toContain("(default: ec)");
    expect(help).toContain("--account-key <p-384|ml-dsa-44> With --rekey: ");
    expect(help).toContain("(default: p-384)");
    expect(help).not.toMatch(/ml-dsa(?!-44)/);
    const plain = ["--rekey", "--http-port", "--json", "--token"];
    for (const option of renew?.options ?? []) {
      expect([option.long, option.description.startsWith("With --rekey: ")]).toEqual([
        option.long,
        !plain.includes(option.long as string),
      ]);
    }
  });
});
