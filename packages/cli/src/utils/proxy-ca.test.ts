import {
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { ErrorCode, VaultError } from "@harpoc/shared";
import type { ProxyClassicalCa } from "@harpoc/core";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, openSync: vi.fn(actual.openSync) };
});
import {
  caFilesLine,
  connectSummary,
  CONSUMER_CA_FILE_MODE,
  consumerCaFiles,
  EXPORTED_CA_FILE_MODE,
  fingerprintPrefix,
  loadProxyCaWiring,
  wipeCaKeys,
  writeCaFile,
  writeConsumerCaFiles,
} from "./proxy-ca.js";

const ROOT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBfixtureROOT\n-----END CERTIFICATE-----\n";
const CERT_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIBfixtureINTERMEDIATE\n-----END CERTIFICATE-----\n";
const KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIGHfixturecaKEYbody\n-----END PRIVATE KEY-----\n";
const FP =
  "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
const NOT_AFTER = Date.UTC(2026, 10, 16, 10, 0, 0);
const CLASSICAL_ROOT_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIBfixtureCLASSICALROOT\n-----END CERTIFICATE-----\n";
const CLASSICAL_CERT_PEM =
  "-----BEGIN CERTIFICATE-----\nMIIBfixtureCLASSICALINTERMEDIATE\n-----END CERTIFICATE-----\n";
const CLASSICAL_FP =
  "CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB";
const MARKER = "zq-foreign-text-marker";

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harpoc-proxy-ca-util-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function material({
  unconstrained = false,
  keyAlgorithm = "ML-DSA-65",
  classical,
}: { unconstrained?: boolean; keyAlgorithm?: string; classical?: ProxyClassicalCa } = {}) {
  return {
    certPem: CERT_PEM,
    keyPem: Buffer.from(KEY_PEM, "utf8"),
    rootPem: ROOT_PEM,
    hosts: ["api.github.com", "127.0.0.1"],
    unconstrained,
    keyAlgorithm,
    notAfter: NOT_AFTER,
    fingerprint256: FP,
    ...(classical === undefined ? {} : { classical }),
  };
}

function liveClassical() {
  return {
    state: "live" as const,
    certPem: CLASSICAL_CERT_PEM,
    keyPem: Buffer.from(KEY_PEM, "utf8"),
    rootPem: CLASSICAL_ROOT_PEM,
    keyAlgorithm: "EC P-384",
    notAfter: NOT_AFTER,
    fingerprint256: CLASSICAL_FP,
  };
}

const EXPIRED_CLASSICAL: ProxyClassicalCa = {
  state: "expired",
  keyAlgorithm: "EC P-384",
  notAfter: Date.UTC(2026, 10, 2),
};

const engineOf = (loaded: ReturnType<typeof material> | null) => ({
  loadProxyCa: vi.fn().mockResolvedValue(loaded),
});

const NO_AGENT = { passConnectAgents: [], classicalAgents: [] };
const FOR_BOB = { passConnectAgents: [], classicalAgents: ["bob"] };

describe("writeCaFile — the token writer's shape", () => {
  it("writes the PEM and replaces an existing file, leaving no temporary", () => {
    const path = join(dir, "ca.pem");
    writeFileSync(path, "an older root\n");

    writeCaFile(path, ROOT_PEM, CONSUMER_CA_FILE_MODE);

    expect(readFileSync(path, "utf8")).toBe(ROOT_PEM);
    expect(readdirSync(dir)).toEqual(["ca.pem"]);
  });

  it.skipIf(process.platform === "win32")(
    "sets the mode whatever the umask: 0640 in a consumer directory, 0644 for an export (POSIX)",
    () => {
      const umask = process.umask(0o077);
      try {
        writeCaFile(join(dir, "consumer.pem"), ROOT_PEM, CONSUMER_CA_FILE_MODE);
        writeCaFile(join(dir, "export.pem"), ROOT_PEM, EXPORTED_CA_FILE_MODE);
      } finally {
        process.umask(umask);
      }

      expect(statSync(join(dir, "consumer.pem")).mode & 0o777).toBe(0o640);
      expect(statSync(join(dir, "export.pem")).mode & 0o777).toBe(0o644);
    },
  );

  it("refuses FILE_IO_ERROR naming the file and the errno code, never the content", async () => {
    const path = join(dir, "missing", "ca.pem");

    const err = await expectVaultError(
      () => writeCaFile(path, ROOT_PEM, CONSUMER_CA_FILE_MODE),
      ErrorCode.FILE_IO_ERROR,
    );

    expect(err.message).toBe(`could not write the CA certificate ${path} (ENOENT)`);
  });

  it("a code off the errno list names unknown error, the code nowhere", async () => {
    const path = join(dir, "ca.pem");
    vi.mocked(openSync).mockImplementationOnce(() => {
      throw Object.assign(new Error(MARKER), { code: MARKER });
    });

    const err = await expectVaultError(
      () => writeCaFile(path, ROOT_PEM, CONSUMER_CA_FILE_MODE),
      ErrorCode.FILE_IO_ERROR,
    );

    expectAbsent(err.message, MARKER, "the message");
    expect(err.message).toBe(`could not write the CA certificate ${path} (unknown error)`);
    expect(err.details).toBeUndefined();
    expect(err.cause).toBeUndefined();
  });
});

describe("writeConsumerCaFiles", () => {
  it("writes each file's root as <dir>/ca.pem, in order, and returns the paths", () => {
    const a = mkdtempSync(join(dir, "a-"));
    const b = mkdtempSync(join(dir, "b-"));

    expect(
      writeConsumerCaFiles([
        { dir: a, rootPem: ROOT_PEM },
        { dir: b, rootPem: CLASSICAL_ROOT_PEM },
      ]),
    ).toEqual([join(a, "ca.pem"), join(b, "ca.pem")]);
    expect(readFileSync(join(a, "ca.pem"), "utf8")).toBe(ROOT_PEM);
    expect(readFileSync(join(b, "ca.pem"), "utf8")).toBe(CLASSICAL_ROOT_PEM);
  });

  it("writes nothing for no directory", () => {
    expect(writeConsumerCaFiles([])).toEqual([]);
  });
});

describe("loadProxyCaWiring", () => {
  let errorSpy: MockInstance<typeof console.error>;

  beforeEach(() => {
    errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
  });

  afterEach(() => {
    errorSpy.mockRestore();
  });

  it("is undefined without a CA", async () => {
    expect(await loadProxyCaWiring(engineOf(null), NO_AGENT)).toBe(undefined);
  });

  it("asks the engine for the classical CA only where an agent is named, so its key is not read without one", async () => {
    const unnamed = engineOf(material());
    const named = engineOf(material({ classical: liveClassical() }));

    await loadProxyCaWiring(unnamed, NO_AGENT);
    await loadProxyCaWiring(named, FOR_BOB);

    expect(unnamed.loadProxyCa.mock.calls).toEqual([[{ classical: false }]]);
    expect(named.loadProxyCa.mock.calls).toEqual([[{ classical: true }]]);
  });

  it("hands the proxy the intermediate, the key bytes and the host list — the root and the flag stay the daemon's", async () => {
    const loaded = material();

    expect(await loadProxyCaWiring(engineOf(loaded), NO_AGENT)).toStrictEqual({
      options: { certPem: CERT_PEM, keyPem: loaded.keyPem, hosts: ["api.github.com", "127.0.0.1"] },
      rootPem: ROOT_PEM,
      keyAlgorithm: "ML-DSA-65",
      postQuantum: true,
      unconstrained: false,
      notAfter: NOT_AFTER,
      fingerprint256: FP,
    });
    expect(errorSpy).toHaveBeenCalledTimes(0);
  });

  it("a live classical CA beside it: the proxy's classical options with the named agents, the chain and its key bytes", async () => {
    const classical = liveClassical();

    const wiring = await loadProxyCaWiring(engineOf(material({ classical })), {
      passConnectAgents: [],
      classicalAgents: ["bob", "carol"],
    });

    expect(wiring?.classical).toStrictEqual({
      options: {
        agents: ["bob", "carol"],
        chain: { certPem: CLASSICAL_CERT_PEM, keyPem: classical.keyPem },
        keyAlgorithm: "EC P-384",
      },
      live: { rootPem: CLASSICAL_ROOT_PEM, fingerprint256: CLASSICAL_FP },
    });
    expect(errorSpy).toHaveBeenCalledTimes(0);
  });

  it.each([
    { label: "an EC P-256 CA", keyAlgorithm: "EC P-256" },
    { label: "an EC P-384 CA of a library caller", keyAlgorithm: "EC P-384" },
  ])("$label is no post-quantum primary", async ({ keyAlgorithm }) => {
    const wiring = await loadProxyCaWiring(engineOf(material({ keyAlgorithm })), NO_AGENT);

    expect(wiring?.keyAlgorithm).toBe(keyAlgorithm);
    expect(wiring?.postQuantum).toBe(false);
  });

  it("an EC P-256 CA prints the line that names what replaces it, a CA of another algorithm none", async () => {
    await loadProxyCaWiring(engineOf(material({ keyAlgorithm: "EC P-384" })), NO_AGENT);
    expect(errorSpy).toHaveBeenCalledTimes(0);

    await loadProxyCaWiring(engineOf(material({ keyAlgorithm: "EC P-256" })), NO_AGENT);
    expect(errorSpy.mock.calls).toEqual([
      [
        "[harpoc] Harpoc CA uses EC P-256 — harpoc proxy ca init --force replaces it with ML-DSA-65",
      ],
    ]);
  });

  describe("no classical CA served beside a named agent", () => {
    it("without a CA is refused CERT_NOT_CONFIGURED, the reason no-primary", async () => {
      const err = await expectVaultError(
        () => loadProxyCaWiring(engineOf(null), FOR_BOB),
        ErrorCode.CERT_NOT_CONFIGURED,
      );

      expect(err.message).toBe(VaultError.proxyClassicalCaNotConfigured("no-primary").message);
    });

    it.each([
      {
        label: "beside an EC P-256 primary",
        keyAlgorithm: "EC P-256",
        reason: "primary-not-post-quantum",
      },
      { label: "beside an ML-DSA-65 primary", keyAlgorithm: "ML-DSA-65", reason: "no-classical" },
    ] as const)(
      "$label is refused CERT_NOT_CONFIGURED, the reason $reason, the primary's key bytes zero-filled and no line printed",
      async ({ keyAlgorithm, reason }) => {
        const loaded = material({ keyAlgorithm, classical: { state: "none" } });

        const err = await expectVaultError(
          () => loadProxyCaWiring(engineOf(loaded), FOR_BOB),
          ErrorCode.CERT_NOT_CONFIGURED,
        );

        expect(err.message).toBe(VaultError.proxyClassicalCaNotConfigured(reason).message);
        expect(allZero(loaded.keyPem)).toBe(true);
        expect(errorSpy).toHaveBeenCalledTimes(0);
      },
    );

    it("a live classical CA an engine answers beside a primary that is not post-quantum is refused too, both key buffers zero-filled", async () => {
      const classical = liveClassical();
      const loaded = material({ keyAlgorithm: "EC P-256", classical });

      const err = await expectVaultError(
        () => loadProxyCaWiring(engineOf(loaded), FOR_BOB),
        ErrorCode.CERT_NOT_CONFIGURED,
      );

      expect(err.message).toBe(
        VaultError.proxyClassicalCaNotConfigured("primary-not-post-quantum").message,
      );
      expect(allZero(loaded.keyPem)).toBe(true);
      expect(allZero(classical.keyPem)).toBe(true);
    });
  });

  describe("an expired classical CA", () => {
    const HEAD = "[harpoc] classical Harpoc CA expired at 2026-11-02T00:00:00.000Z —";
    const UNTIL = "until harpoc proxy ca init --classical --force";

    it("is wired without a chain and without a root", async () => {
      const wiring = await loadProxyCaWiring(engineOf(material({ classical: EXPIRED_CLASSICAL })), {
        passConnectAgents: ["carol"],
        classicalAgents: ["bob", "carol"],
      });

      expect(wiring?.classical).toStrictEqual({
        options: { agents: ["bob", "carol"], keyAlgorithm: "EC P-384" },
      });
    });

    it.each<[string, string[], string]>([
      [
        "no named agent has a --proxy-pass-connect spec: the 501 for each",
        [],
        `${HEAD} CONNECT to its hosts answers 501 to bob, carol, dave ${UNTIL}`,
      ],
      [
        "a spec of an agent that is not named classical changes nothing",
        ["alice"],
        `${HEAD} CONNECT to its hosts answers 501 to bob, carol, dave ${UNTIL}`,
      ],
      [
        "some have a spec of their own: the 501 for the others, a clause for them",
        ["alice", "dave", "bob"],
        `${HEAD} CONNECT to its hosts answers 501 to carol ${UNTIL}; for bob, dave the blind tunnels of --proxy-pass-connect stay served and every other host is refused`,
      ],
      [
        "each has a spec of its own: that clause alone, no 501",
        ["bob", "carol", "dave"],
        `${HEAD} for bob, carol, dave the blind tunnels of --proxy-pass-connect stay served and every other host is refused ${UNTIL}`,
      ],
    ])("%s", async (_label, passConnectAgents, line) => {
      await loadProxyCaWiring(engineOf(material({ classical: EXPIRED_CLASSICAL })), {
        passConnectAgents,
        classicalAgents: ["bob", "carol", "dave"],
      });

      expect(errorSpy.mock.calls).toEqual([[line]]);
    });
  });

  describe("a throw behind the load", () => {
    it("a line that cannot be formatted leaves the primary's key bytes zero-filled", async () => {
      const loaded = material({ classical: { ...EXPIRED_CLASSICAL, notAfter: Number.NaN } });

      await expect(loadProxyCaWiring(engineOf(loaded), FOR_BOB)).rejects.toThrow(RangeError);

      expect(allZero(loaded.keyPem)).toBe(true);
    });

    it("a field that throws when read leaves both key buffers zero-filled", async () => {
      const classical = liveClassical();
      const loaded = material({ classical });
      Object.defineProperty(loaded, "rootPem", {
        get: () => {
          throw new Error(MARKER);
        },
      });

      await expect(loadProxyCaWiring(engineOf(loaded), FOR_BOB)).rejects.toThrow(MARKER);

      expect(allZero(loaded.keyPem)).toBe(true);
      expect(allZero(classical.keyPem)).toBe(true);
    });
  });

  describe("an expired CA", () => {
    const EXPIRED = "[harpoc] Harpoc CA expired at 2026-11-01T00:00:00.000Z";

    const expired = () => ({
      loadProxyCa: vi.fn().mockRejectedValue(VaultError.proxyCaExpired("2026-11-01T00:00:00.000Z")),
    });

    it("without a blind-tunnel spec: undefined, and the line says no host is intercepted until a new CA", async () => {
      expect(await loadProxyCaWiring(expired(), NO_AGENT)).toBe(undefined);

      expect(errorSpy.mock.calls).toEqual([
        [`${EXPIRED} — no host is intercepted until harpoc proxy ca init --force`],
      ]);
    });

    it("beside a blind-tunnel spec: undefined, and the line adds that blind tunnels stay served and a brokered host is refused", async () => {
      expect(
        await loadProxyCaWiring(expired(), { passConnectAgents: ["alice"], classicalAgents: [] }),
      ).toBe(undefined);

      expect(errorSpy.mock.calls).toEqual([
        [
          `${EXPIRED} — no host is intercepted until harpoc proxy ca init --force; blind tunnels stay served, a brokered host is refused`,
        ],
      ]);
    });

    it("with an agent named classical: undefined and the same line, no refusal", async () => {
      expect(await loadProxyCaWiring(expired(), FOR_BOB)).toBe(undefined);

      expect(errorSpy.mock.calls).toEqual([
        [`${EXPIRED} — no host is intercepted until harpoc proxy ca init --force`],
      ]);
    });
  });
});

describe("consumerCaFiles", () => {
  const CONSUMERS = [
    { consumer: "alice", dir: "/run/harpoc/alice" },
    { consumer: "bob", dir: "/run/harpoc/bob" },
    { consumer: "bobby", dir: "/run/harpoc/bobby" },
  ];

  async function wiringOf(classical?: ProxyClassicalCa) {
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      return (await loadProxyCaWiring(engineOf(material({ classical })), {
        passConnectAgents: [],
        classicalAgents: classical === undefined ? [] : ["bob"],
      })) as NonNullable<Awaited<ReturnType<typeof loadProxyCaWiring>>>;
    } finally {
      error.mockRestore();
    }
  }

  it("gives every directory the primary's root where no agent is classical", async () => {
    expect(consumerCaFiles(await wiringOf(), CONSUMERS)).toEqual(
      CONSUMERS.map(({ dir: path }) => ({ dir: path, rootPem: ROOT_PEM })),
    );
  });

  it("gives the directory of a classical agent's name the classical root, every other the primary's", async () => {
    expect(consumerCaFiles(await wiringOf(liveClassical()), CONSUMERS)).toEqual([
      { dir: "/run/harpoc/alice", rootPem: ROOT_PEM },
      { dir: "/run/harpoc/bob", rootPem: CLASSICAL_ROOT_PEM },
      { dir: "/run/harpoc/bobby", rootPem: ROOT_PEM },
    ]);
  });

  it("leaves a classical agent's directory out where the classical CA has expired", async () => {
    expect(consumerCaFiles(await wiringOf(EXPIRED_CLASSICAL), CONSUMERS)).toEqual([
      { dir: "/run/harpoc/alice", rootPem: ROOT_PEM },
      { dir: "/run/harpoc/bobby", rootPem: ROOT_PEM },
    ]);
  });
});

describe("caFilesLine", () => {
  const NO_DIRECTORY =
    "[harpoc] Harpoc CA: no consumer directory, no ca.pem written (harpoc proxy ca export prints the certificate)";

  async function lineFor(names: string[], classical?: ProxyClassicalCa) {
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      const wiring = (await loadProxyCaWiring(engineOf(material({ classical })), {
        passConnectAgents: [],
        classicalAgents: classical === undefined ? [] : ["bob", "carol"],
      })) as NonNullable<Awaited<ReturnType<typeof loadProxyCaWiring>>>;
      const consumers = names.map((name) => ({ consumer: name, dir: `/run/harpoc/${name}` }));
      return caFilesLine(wiring, consumers.length, consumerCaFiles(wiring, consumers));
    } finally {
      error.mockRestore();
    }
  }

  it("without a classical CA: the certificate and the count of directories, or the command that prints it", async () => {
    expect(await lineFor([])).toBe(NO_DIRECTORY);
    expect(await lineFor(["alice"])).toBe(
      "[harpoc] Harpoc CA: the certificate written to 1 consumer directory (<consumer>/ca.pem)",
    );
    expect(await lineFor(["alice", "bob"])).toBe(
      "[harpoc] Harpoc CA: the certificate written to 2 consumer directories (<consumer>/ca.pem)",
    );
  });

  it("beside a live classical CA without a consumer directory: both commands, the classical one for its agents", async () => {
    expect(await lineFor([], liveClassical())).toBe(
      "[harpoc] Harpoc CA: no consumer directory, no ca.pem written (harpoc proxy ca export prints the certificate, harpoc proxy ca export --classical the classical one, for bob, carol)",
    );
  });

  it.each<[string, string[], string]>([
    [
      "both roots written",
      ["alice", "bob", "carol", "dave", "erin"],
      "the certificate written to 3 consumer directories and the classical one to 2 consumer directories",
    ],
    [
      "one directory each",
      ["alice", "bob"],
      "the certificate written to 1 consumer directory and the classical one to 1 consumer directory",
    ],
    [
      "a classical agent without a directory of its name",
      ["alice"],
      "the certificate written to 1 consumer directory and the classical one to 0 consumer directories",
    ],
  ])(
    "beside a live classical CA the two roots are counted apart: %s",
    async (_label, names, text) => {
      expect(await lineFor(names, liveClassical())).toBe(
        `[harpoc] Harpoc CA: ${text} (<consumer>/ca.pem)`,
      );
    },
  );

  it("beside an expired classical CA the lines are those without one, and none where every directory is left out", async () => {
    expect(await lineFor([], EXPIRED_CLASSICAL)).toBe(NO_DIRECTORY);
    expect(await lineFor(["alice", "bob"], EXPIRED_CLASSICAL)).toBe(
      "[harpoc] Harpoc CA: the certificate written to 1 consumer directory (<consumer>/ca.pem)",
    );
    expect(await lineFor(["bob"], EXPIRED_CLASSICAL)).toBe(undefined);
  });
});

describe("wipeCaKeys", () => {
  it("zero-fills both key buffers", async () => {
    const classical = liveClassical();
    const loaded = material({ classical });

    wipeCaKeys(await loadProxyCaWiring(engineOf(loaded), FOR_BOB));

    expect(allZero(loaded.keyPem)).toBe(true);
    expect(allZero(classical.keyPem)).toBe(true);
  });
});

describe("the startup line's CONNECT clause", () => {
  it("names the first eight octets of the fingerprint", () => {
    expect(fingerprintPrefix(FP)).toBe("AB:CD:EF:01:23:45:67:89…");
  });

  it.each<[string, boolean, string[], string]>([
    [
      "a constrained CA: the host count in the form integration's CONNECT rows match",
      false,
      [],
      " — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…)",
    ],
    [
      "a constrained CA with a classical one beside it",
      false,
      ["bob", "carol"],
      " — CONNECT for 2 host(s) (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…; classical EC P-384, SHA-256 CD:EF:01:23:45:67:89:AB…, for bob, carol)",
    ],
    [
      "the fallback: the same count, the certificates unconstrained and their expiry",
      true,
      [],
      " — CONNECT for 2 host(s), certificates unconstrained (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…, until 2026-11-16T10:00:00.000Z)",
    ],
    [
      "the fallback with a classical one beside it",
      true,
      ["bob"],
      " — CONNECT for 2 host(s), certificates unconstrained (Harpoc CA ML-DSA-65, SHA-256 AB:CD:EF:01:23:45:67:89…, until 2026-11-16T10:00:00.000Z; classical EC P-384, SHA-256 CD:EF:01:23:45:67:89:AB…, for bob)",
    ],
  ])("%s", async (_label, unconstrained, agents, clause) => {
    const classical = agents.length === 0 ? undefined : liveClassical();
    const wiring = await loadProxyCaWiring(engineOf(material({ unconstrained, classical })), {
      passConnectAgents: [],
      classicalAgents: agents,
    });

    expect(connectSummary(wiring as NonNullable<typeof wiring>)).toBe(clause);
  });
});
