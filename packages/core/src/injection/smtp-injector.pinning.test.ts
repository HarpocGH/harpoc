import { afterEach, describe, expect, it, vi } from "vitest";
import { connect as netConnect } from "node:net";
import type { LookupFunction, NetConnectOpts } from "node:net";
import { connect as tlsConnect } from "node:tls";
import type { ConnectionOptions } from "node:tls";
import type { SmtpAction } from "@harpoc/shared";
import { ErrorCode, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";

const PIN = vi.hoisted(() => ({ host: "fixture.example.com", address: "127.0.0.1" }));
const SMTP_VALUE = "smtpuser:smtppass";

vi.mock("./url-validator.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./url-validator.js")>();
  return {
    ...actual,
    validateHostPort: vi.fn(async (host: string, port: number) => {
      if (host === PIN.host || host === PIN.address) {
        return { host, port, resolvedAddress: PIN.address };
      }
      if (host === "localhost") {
        return { host, port, resolvedAddress: host, resolvedAddresses: [PIN.address] };
      }
      throw new Error(`unexpected host ${host}`);
    }),
  };
});

vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

import type { FakeSmtp } from "./mail/__fixtures__/fake-smtp-server.js";
import { getFixtureCaPem, startFakeSmtp } from "./mail/__fixtures__/fake-smtp-server.js";
import { SmtpInjector } from "./smtp-injector.js";
import { validateHostPort } from "./url-validator.js";

const realTlsConnect = (await vi.importActual<typeof import("node:tls")>("node:tls")).connect;

let server: FakeSmtp | undefined;

afterEach(async () => {
  vi.mocked(netConnect).mockClear();
  vi.mocked(tlsConnect).mockClear();
  if (server) {
    await server.close();
    server = undefined;
  }
});

describe("SMTP DNS-rebinding pinning", () => {
  it("dials the address resolved at validation time while TLS stays bound to the logical host", async () => {
    server = await startFakeSmtp({ starttls: false, implicitTls: true, authMechanisms: ["PLAIN"] });
    const action: SmtpAction = {
      type: "smtp",
      host: PIN.host,
      port: server.port,
      security: "tls",
      from: "sender@example.com",
      to: ["to@example.com"],
      subject: "pinned",
      text: "body",
      timeout_ms: 5_000,
    };

    const { result } = await new SmtpInjector().run(
      action,
      SMTP_VALUE,
      injectionPolicyInputSchema.parse({ host_allowlist: [`${PIN.host}:${String(action.port)}`] }),
      { tls: { ca: getFixtureCaPem() } },
      undefined,
    );

    const call = vi.mocked(validateHostPort).mock.calls.find(([host]) => host === PIN.host);
    expect(call?.length).toBe(3);
    expect(call?.[1]).toBe(server.port);
    expect(call?.[2]?.parts).toMatchObject({
      kind: "echo",
      source: "action",
      path: ["host"],
      shown: PIN.host,
    });
    expect(Object.keys(call?.[2] ?? {})).toEqual(["parts"]);
    expect(tlsConnect).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ host: PIN.address, port: server.port, servername: PIN.host }),
    );
    expect(result.accepted).toBe(1);
    expect(server.wire().postTls.toString("latin1")).toContain("MAIL FROM:<sender@example.com>");
  });

  it("sets no TLS ServerName for an IP-literal host (RFC 6066, DEP0123); a certificate that does not name the address is refused before any credential byte", async () => {
    server = await startFakeSmtp({ starttls: false, implicitTls: true, authMechanisms: ["PLAIN"] });
    const action: SmtpAction = {
      type: "smtp",
      host: PIN.address,
      port: server.port,
      security: "tls",
      from: "sender@example.com",
      to: ["to@example.com"],
      subject: "literal",
      text: "body",
      timeout_ms: 5_000,
    };

    // The fixture certificate names fixture.example.com and alt.example.com only, so the
    // identity check refuses it for the literal — the dial itself is what this case pins.
    await expectVaultError(
      () =>
        new SmtpInjector().run(
          action,
          SMTP_VALUE,
          injectionPolicyInputSchema.parse({
            host_allowlist: [`${PIN.address}:${String(action.port)}`],
          }),
          { tls: { ca: getFixtureCaPem() } },
          undefined,
        ),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );

    expect(tlsConnect).toHaveBeenCalledOnce();
    const options = vi.mocked(tlsConnect).mock.calls[0]?.[0] as unknown as ConnectionOptions;
    expect(options).toMatchObject({ host: PIN.address, port: server.port });
    expect(options).not.toHaveProperty("servername");
    expect(server.wire().postTls.length).toBe(0);
  });

  it.each([
    ["implicit TLS", "tls", true],
    ["STARTTLS", "starttls", false],
  ] as const)(
    "dials the name localhost over %s through a lookup that serves exactly the validator's answers and fails any other name; the TLS handshake with the fixture refuses its certificate, which names no localhost (ERR_TLS_CERT_ALTNAME_INVALID), SMTP_DELIVERY_FAILED naming the target as sent, before any credential byte",
    async (_leg, security, implicitTls) => {
      const tlsErrors: unknown[] = [];
      vi.mocked(tlsConnect).mockImplementationOnce(((options: ConnectionOptions) => {
        const socket = realTlsConnect(options);
        socket.on("error", (err: NodeJS.ErrnoException) => tlsErrors.push(err.code));
        return socket;
      }) as unknown as typeof tlsConnect);
      server = await startFakeSmtp({
        starttls: !implicitTls,
        implicitTls,
        authMechanisms: ["PLAIN"],
      });
      const action: SmtpAction = {
        type: "smtp",
        host: "localhost",
        port: server.port,
        security,
        from: "sender@example.com",
        to: ["to@example.com"],
        subject: "localhost",
        text: "body",
        timeout_ms: 5_000,
      };

      const err = await expectVaultError(
        () =>
          new SmtpInjector().run(
            action,
            SMTP_VALUE,
            injectionPolicyInputSchema.parse({
              host_allowlist: [`localhost:${String(action.port)}`],
            }),
            { tls: { ca: getFixtureCaPem() } },
            undefined,
          ),
        ErrorCode.SMTP_DELIVERY_FAILED,
      );

      expect(err.message).toBe(`SMTP delivery failed: localhost:${String(server.port)}`);
      expect(tlsErrors).toEqual(["ERR_TLS_CERT_ALTNAME_INVALID"]);
      const dialled = (
        implicitTls
          ? vi.mocked(tlsConnect).mock.calls[0]?.[0]
          : vi.mocked(netConnect).mock.calls[0]?.[0]
      ) as (NetConnectOpts & { host?: string; port?: number; lookup?: LookupFunction }) | undefined;
      const servedBy = (hostname: string): Promise<unknown> =>
        new Promise((resolve) => {
          if (dialled?.lookup === undefined) {
            resolve("no lookup handed");
            return;
          }
          dialled.lookup(hostname, { all: true }, (err, address) => resolve(err?.code ?? address));
        });
      expect([dialled?.host, dialled?.port]).toEqual(["localhost", server.port]);
      expect(await servedBy("localhost")).toEqual([{ address: PIN.address, family: 4 }]);
      expect(await servedBy("elsewhere.example")).toBe("ENOTFOUND");
      expect(server.wire().postTls.length).toBe(0);
    },
  );
});
