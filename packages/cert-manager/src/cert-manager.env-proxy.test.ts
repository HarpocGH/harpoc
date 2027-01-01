import { execFile } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo, Server } from "node:net";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { envProxyEnv, probeEnvProxy, startProxyRecorder } from "@harpoc/test-utils";
import type { ProxyRecorder } from "@harpoc/test-utils";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { generateCertKeyPair } from "./key-pair.js";

const ENTRY = join(import.meta.dirname, "..", "dist", "index.js");
const CERTS = join(import.meta.dirname, "__fixtures__", "certs");
const CHILD_TIMEOUT_MS = 20_000;

/** The engine lets both calls pass and is asked for the stored material of a renewal alone: both end at the directory, and it takes their row. */
const CHILD = [
  `import { CertManager } from ${JSON.stringify(pathToFileURL(ENTRY).href)};`,
  "const { ROW_DIRECTORY_URL: directoryUrl, ROW_CALL: call, ROW_STORED: stored } = process.env;",
  "const { account, pem } = JSON.parse(stored);",
  "const pass = async () => undefined;",
  "const engine = { assertCertificateImportable: pass, assertCertificateUpdatable: pass,",
  "  auditCertificateFailure: () => undefined,",
  "  getAcmeAccount: async () => account, getCertificatePem: () => pem };",
  "const manager = new CertManager(engine, { directoryUrl });",
  "const outcome = call === 'issueWithAcme'",
  "  ? manager.issueWithAcme('row', { domains: ['row.example.com'], email: 'ops@example.com' })",
  "  : manager.renewCertificate('row');",
  "process.stdout.write(await outcome.then(() => 'done', (err) => String(err.code)));",
].join("\n");

const fixture = (name: string): string => readFileSync(join(CERTS, name), "utf8");

const STORED = JSON.stringify({
  account: JSON.stringify({
    privateKeyPem: generateCertKeyPair({ algorithm: "ec", namedCurve: "P-384" }).privateKeyPem,
    accountUrl: "https://acme.example.com/acme/acct/1",
  }),
  pem: {
    certificatePem: fixture("rsa-cert.pem"),
    csrPem: fixture("csr-fixture.pem"),
    pqKeyExchange: false,
  },
});

describe("CertManager under NODE_USE_ENV_PROXY=1 (a child node on the built package)", () => {
  let recorder: ProxyRecorder;
  let ca: Server;
  let connections = 0;

  function codeInChild(call: "issueWithAcme" | "renewCertificate"): Promise<string> {
    const { port } = ca.address() as AddressInfo;
    return new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", CHILD],
        {
          env: {
            ...envProxyEnv(recorder.url),
            ROW_CALL: call,
            ROW_DIRECTORY_URL: `https://127.0.0.1:${String(port)}/directory`,
            ROW_STORED: STORED,
          },
          timeout: CHILD_TIMEOUT_MS,
          windowsHide: true,
        },
        (err, out) => {
          if (err === null) resolve(out);
          else reject(err);
        },
      );
    });
  }

  beforeAll(async () => {
    recorder = await startProxyRecorder();
    ca = createServer((socket) => {
      connections += 1;
      socket.on("error", () => undefined);
      socket.destroy();
    });
    await new Promise<void>((resolve) => ca.listen(0, "127.0.0.1", resolve));
    expect(existsSync(ENTRY)).toBe(true);
    const probe = await probeEnvProxy();
    const slots = `undici's dispatcher slots: ${probe.slots.map(String).join(", ")}`;
    expect(probe, slots).toMatchObject({ installed: true });
  }, 30_000);

  beforeEach(() => {
    recorder.seen.length = 0;
    connections = 0;
  });

  afterAll(async () => {
    await recorder.close();
    await new Promise<void>((resolve) => ca.close(() => resolve()));
  });

  it("an issuance under `NODE_USE_ENV_PROXY=1` goes to the CA itself", async () => {
    const code = await codeInChild("issueWithAcme");

    expect({ proxy: recorder.seen, connections }).toEqual({
      proxy: [],
      connections: 1,
    });
    expect(code).toBe("CERT_ACME_FAILED");
  }, 30_000);

  it("a renewal under `NODE_USE_ENV_PROXY=1` goes to the CA itself", async () => {
    const code = await codeInChild("renewCertificate");

    expect({ proxy: recorder.seen, connections }).toEqual({
      proxy: [],
      connections: 1,
    });
    expect(code).toBe("CERT_ACME_FAILED");
  }, 30_000);
});
