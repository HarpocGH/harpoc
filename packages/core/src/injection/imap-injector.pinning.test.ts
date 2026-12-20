import { afterEach, describe, expect, it, vi } from "vitest";
import type { LookupFunction } from "node:net";
import { connect as tlsConnect } from "node:tls";
import type { ConnectionOptions } from "node:tls";
import type { ImapAction } from "@harpoc/shared";
import { ErrorCode, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";

const PIN = vi.hoisted(() => ({ host: "fixture.example.com", address: "127.0.0.1" }));
const IMAP_VALUE = "imapuser:imappass";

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

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

import type { FakeImap } from "./mail/__fixtures__/fake-imap-server.js";
import { getFixtureCaPem, startFakeImap } from "./mail/__fixtures__/fake-imap-server.js";
import { ImapInjector } from "./imap-injector.js";
import { validateHostPort } from "./url-validator.js";

const realTlsConnect = (await vi.importActual<typeof import("node:tls")>("node:tls")).connect;

let server: FakeImap | undefined;

afterEach(async () => {
  vi.mocked(tlsConnect).mockClear();
  if (server) {
    await server.close();
    server = undefined;
  }
});

describe("IMAP DNS-rebinding pinning", () => {
  it("dials the address resolved at validation time while TLS stays bound to the logical host", async () => {
    server = await startFakeImap({ searchResults: [4, 9] });
    const action: ImapAction = {
      type: "imap",
      host: PIN.host,
      port: server.port,
      mailbox: "INBOX",
      operation: { kind: "search", unseen: true },
      timeout_ms: 5_000,
    };

    const { result } = await new ImapInjector().run(
      action,
      IMAP_VALUE,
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
    expect(result).toEqual({ type: "imap", operation: "search", uids: [4, 9] });
    expect(server.commands().map((command) => command.name)).toContain("UID SEARCH");
  });

  it("sets no TLS ServerName for an IP-literal host (RFC 6066, DEP0123); a certificate that does not name the address is refused before any credential byte", async () => {
    server = await startFakeImap({ searchResults: [4, 9] });
    const action: ImapAction = {
      type: "imap",
      host: PIN.address,
      port: server.port,
      mailbox: "INBOX",
      operation: { kind: "search", unseen: true },
      timeout_ms: 5_000,
    };

    // The fixture certificate names fixture.example.com and alt.example.com only, so the
    // identity check refuses it for the literal — the dial itself is what this case pins.
    await expectVaultError(
      () =>
        new ImapInjector().run(
          action,
          IMAP_VALUE,
          injectionPolicyInputSchema.parse({
            host_allowlist: [`${PIN.address}:${String(action.port)}`],
          }),
          { tls: { ca: getFixtureCaPem() } },
          undefined,
        ),
      ErrorCode.IMAP_OPERATION_FAILED,
    );

    expect(tlsConnect).toHaveBeenCalledOnce();
    const options = vi.mocked(tlsConnect).mock.calls[0]?.[0] as unknown as ConnectionOptions;
    expect(options).toMatchObject({ host: PIN.address, port: server.port });
    expect(options).not.toHaveProperty("servername");
    expect(server.commands()).toEqual([]);
  });

  it("dials the name localhost through a lookup that serves exactly the validator's answers and fails any other name; the TLS handshake with the fixture refuses its certificate, which names no localhost (ERR_TLS_CERT_ALTNAME_INVALID), IMAP_OPERATION_FAILED naming the connect and the target as sent, before any command", async () => {
    const tlsErrors: unknown[] = [];
    vi.mocked(tlsConnect).mockImplementationOnce(((options: ConnectionOptions) => {
      const socket = realTlsConnect(options);
      socket.on("error", (err: NodeJS.ErrnoException) => tlsErrors.push(err.code));
      return socket;
    }) as unknown as typeof tlsConnect);
    server = await startFakeImap({ searchResults: [4, 9] });
    const action: ImapAction = {
      type: "imap",
      host: "localhost",
      port: server.port,
      mailbox: "INBOX",
      operation: { kind: "search", unseen: true },
      timeout_ms: 5_000,
    };

    const err = await expectVaultError(
      () =>
        new ImapInjector().run(
          action,
          IMAP_VALUE,
          injectionPolicyInputSchema.parse({
            host_allowlist: [`localhost:${String(action.port)}`],
          }),
          { tls: { ca: getFixtureCaPem() } },
          undefined,
        ),
      ErrorCode.IMAP_OPERATION_FAILED,
    );

    expect(err.message).toBe(`IMAP operation 'connect' failed: localhost:${String(server.port)}`);
    expect(tlsErrors).toEqual(["ERR_TLS_CERT_ALTNAME_INVALID"]);
    const options = vi.mocked(tlsConnect).mock.calls[0]?.[0] as unknown as
      (ConnectionOptions & { lookup?: LookupFunction }) | undefined;
    const servedBy = (hostname: string): Promise<unknown> =>
      new Promise((resolve) => {
        if (options?.lookup === undefined) {
          resolve("no lookup handed");
          return;
        }
        options.lookup(hostname, { all: true }, (err, address) => resolve(err?.code ?? address));
      });
    expect([options?.host, options?.port]).toEqual(["localhost", server.port]);
    expect(await servedBy("localhost")).toEqual([{ address: PIN.address, family: 4 }]);
    expect(await servedBy("elsewhere.example")).toBe("ENOTFOUND");
    expect(server.commands()).toEqual([]);
  });
});
