import { randomBytes } from "node:crypto";
import { Socket } from "node:net";
import type { SecureContextOptions } from "node:tls";
import type { SmtpAction } from "@harpoc/shared";
import { ErrorCode, VaultError, injectionPolicyInputSchema } from "@harpoc/shared";
import { expectVaultError, pqPeerOptions, pqPeerRows } from "@harpoc/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";
import { createPinnedLookup } from "../http-injector.js";
import { ImapInjector } from "../imap-injector.js";
import { assertPqGroup, pqTlsOptions } from "../pq-tls.js";
import { SmtpInjector } from "../smtp-injector.js";
import { startFakeImap } from "./__fixtures__/fake-imap-server.js";
import type { ImapScript } from "./__fixtures__/fake-imap-server.js";
import { FIXTURE_HOST, getFixtureCaPem, startFakeSmtp } from "./__fixtures__/fake-smtp-server.js";
import type { SmtpScript } from "./__fixtures__/fake-smtp-server.js";
import { ImapClient } from "./imap-client.js";
import type { ImapConnectOptions } from "./imap-client.js";
import { sendSmtp } from "./smtp-client.js";
import type { SmtpSendOptions } from "./smtp-client.js";

vi.mock("../pq-tls.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../pq-tls.js")>();
  return {
    ...actual,
    assertPqGroup: vi.fn(actual.assertPqGroup),
    pqTlsOptions: vi.fn(actual.pqTlsOptions),
  };
});

const USER = "ops";
const PASSWORD = randomBytes(18).toString("base64url");
const REFUSED = VaultError.pqKeyExchangeRequired("refused");
const NODE = VaultError.pqKeyExchangeRequired("node");
const CONTEXT = VaultError.pqKeyExchangeRequired("context");

/** Neither node's own list nor the hybrid one holds it: this server answers every client with an alert 40. */
const NO_COMMON_GROUP: SecureContextOptions = { ecdhCurve: "ffdhe8192", minVersion: "TLSv1.3" };

interface MailServer {
  port: number;
  agreed(): number;
  /** The first word of each line, never the rest, which holds the login's bytes. */
  inClear(): string[];
  behindHandshake(): string[];
  close(): Promise<void>;
}

const closers: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
  vi.mocked(assertPqGroup).mockReset();
  vi.mocked(pqTlsOptions).mockReset();
});

/** Every connect of a socket from here to the row's end. */
function dials(): MockInstance {
  const connects = vi.spyOn(Socket.prototype, "connect");
  closers.push(() => Promise.resolve(connects.mockRestore()));
  return connects;
}

function verbs(bytes: Buffer): string[] {
  const lines = bytes.toString("latin1").split("\r\n").slice(0, -1);
  return lines.map((line) => line.split(" ")[0] as string);
}

async function smtpServer(
  script: Partial<SmtpScript>,
  tls: SecureContextOptions,
): Promise<MailServer> {
  const { port, agreed, wire, close } = await startFakeSmtp(
    { starttls: false, authMechanisms: ["PLAIN"], ...script },
    tls,
  );
  return {
    port,
    agreed,
    inClear: () => verbs(wire().plaintext),
    behindHandshake: () => verbs(wire().postTls),
    close,
  };
}

async function imapServer(script: ImapScript, tls: SecureContextOptions): Promise<MailServer> {
  const { port, agreed, commands, close } = await startFakeImap(script, tls);
  return {
    port,
    agreed,
    inClear: () => [],
    behindHandshake: () => commands().map(({ name }) => name),
    close,
  };
}

const target = (port: number) => ({
  host: FIXTURE_HOST,
  port,
  address: "127.0.0.1",
  lookup: createPinnedLookup(new Map()),
  auth: { kind: "password" as const, username: USER, password: PASSWORD },
  timeoutMs: 5_000,
  tls: { ca: getFixtureCaPem() },
});

type Requirement = Pick<SmtpSendOptions, "pqKeyExchange">;

const send = (
  { port }: { port: number },
  security: SmtpSendOptions["security"],
  options: Requirement & Partial<SmtpSendOptions>,
): Promise<unknown> =>
  sendSmtp({
    ...target(port),
    security,
    envelope: { from: "ops@example.com", recipients: ["dev@example.com"] },
    message: "Subject: hello\r\n\r\ngreen\r\n",
    ...options,
  });

async function login(
  { port }: { port: number },
  options: Requirement & Partial<ImapConnectOptions>,
): Promise<void> {
  const client = await ImapClient.connect({ ...target(port), ...options });
  await client.logout();
}

interface Leg {
  leg: string;
  code: ErrorCode;
  /** What the client writes in clear before its handshake, whatever comes of it. */
  inClear: string[];
  start(tls: SecureContextOptions): Promise<MailServer>;
  use(server: { port: number }, options: Requirement): Promise<unknown>;
}

const LEGS: Leg[] = [
  {
    leg: "SMTP tls",
    code: ErrorCode.SMTP_DELIVERY_FAILED,
    inClear: [],
    start: (tls) => smtpServer({ implicitTls: true }, tls),
    use: (server, options) => send(server, "tls", options),
  },
  {
    leg: "SMTP starttls",
    code: ErrorCode.SMTP_DELIVERY_FAILED,
    inClear: ["EHLO", "STARTTLS"],
    // It takes a login in clear too, so a client that began one ahead of the upgrade would be seen.
    start: (tls) => smtpServer({ starttls: true, plaintextAuth: true }, tls),
    use: (server, options) => send(server, "starttls", options),
  },
  {
    leg: "IMAP",
    code: ErrorCode.IMAP_OPERATION_FAILED,
    inClear: [],
    start: (tls) => imapServer({}, tls),
    use: (server, options) => login(server, options),
  },
];

describe.each(LEGS)("$leg under pqKeyExchange", ({ code, inClear, start, use }) => {
  async function started(tls: SecureContextOptions): Promise<MailServer> {
    const server = await start(tls);
    closers.push(server.close);
    return server;
  }

  pqPeerRows({
    start: (peer) => start(pqPeerOptions(peer)),
    use: (server) => use(server, { pqKeyExchange: true }),
    reached: (server) => server.behindHandshake().length,
    agreed: (server) => server.agreed(),
    stop: (server) => server.close(),
  });

  it("a group off the list ends the session before the login, no line behind the handshake", async () => {
    const server = await started(pqPeerOptions("hybrid-only"));
    vi.mocked(assertPqGroup).mockImplementationOnce(() => {
      throw REFUSED;
    });

    const refusal = await expectVaultError(
      () => use(server, { pqKeyExchange: true }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(REFUSED.message);
    // A line sent ahead of the refusal can still be on its way: `close` waits for the server to see the session end.
    await server.close();
    expect(server.agreed()).toBe(1);
    expect(server.behindHandshake()).toEqual([]);
    expect(server.inClear()).toEqual(inClear);
  });

  it("on a Node without the groups the use is refused, nothing dialled", async () => {
    const server = await started(pqPeerOptions("hybrid-only"));
    vi.mocked(pqTlsOptions).mockImplementationOnce(() => {
      throw NODE;
    });
    const connects = dials();

    const refusal = await expectVaultError(
      () => use(server, { pqKeyExchange: true }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(NODE.message);
    expect(connects).toHaveBeenCalledTimes(0);
  });

  it(`the alert 40 of a handshake is the refusal under the requirement and ${code} without it`, async () => {
    const server = await started(NO_COMMON_GROUP);

    const refusal = await expectVaultError(
      () => use(server, { pqKeyExchange: true }),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );
    expect(refusal.message).toBe(REFUSED.message);

    await expectVaultError(() => use(server, { pqKeyExchange: false }), code);
    expect(server.agreed()).toBe(0);
  });
});

describe("tls: false beside the requirement", () => {
  const VALUE = `${USER}:${PASSWORD}`;

  const plainServer = async (): Promise<MailServer> => {
    const server = await smtpServer({ plaintextAuth: true }, {});
    closers.push(server.close);
    return server;
  };
  const policyFor = ({ port }: { port: number }) =>
    injectionPolicyInputSchema.parse({
      host_allowlist: [`127.0.0.1:${port}`],
      pq_key_exchange: true,
    });

  it.each(["tls", "starttls"] as const)(
    "SmtpInjector refuses a send by %s before its client is called, no login in clear",
    async (security) => {
      const server = await plainServer();
      const handed = vi.fn(sendSmtp);
      const action: SmtpAction = {
        type: "smtp",
        host: "127.0.0.1",
        port: server.port,
        security,
        from: "ops@example.com",
        to: ["dev@example.com"],
        subject: "hello",
        text: "green",
      };
      const sent = new SmtpInjector({ sendSmtp: handed }).run(
        action,
        VALUE,
        policyFor(server),
        { tls: false },
        undefined,
      );
      await sent.catch(() => undefined);

      expect(server.inClear()).toEqual([]);
      expect(handed).toHaveBeenCalledTimes(0);
      const refusal = await expectVaultError(() => sent, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(refusal.message).toBe(CONTEXT.message);
    },
  );

  it.each(["tls", "starttls"] as const)(
    "sendSmtp refuses a send by %s itself, nothing dialled",
    async (security) => {
      const server = await plainServer();
      const connects = dials();
      const sent = send(server, security, { tls: false, pqKeyExchange: true });
      await sent.catch(() => undefined);

      expect(server.inClear()).toEqual([]);
      expect(connects).toHaveBeenCalledTimes(0);
      const refusal = await expectVaultError(() => sent, ErrorCode.PQ_KEY_EXCHANGE_REQUIRED);
      expect(refusal.message).toBe(CONTEXT.message);
    },
  );

  it("ImapInjector refuses before its client is called", async () => {
    const server = await startFakeImap({});
    closers.push(server.close);
    const handed = vi.fn((opts: ImapConnectOptions) => ImapClient.connect(opts));

    const refusal = await expectVaultError(
      () =>
        new ImapInjector({ connectImap: handed }).run(
          {
            type: "imap",
            host: "127.0.0.1",
            port: server.port,
            mailbox: "INBOX",
            operation: { kind: "search" },
          },
          VALUE,
          policyFor(server),
          { tls: false },
          undefined,
        ),
      ErrorCode.PQ_KEY_EXCHANGE_REQUIRED,
    );

    expect(refusal.message).toBe(CONTEXT.message);
    expect(handed).toHaveBeenCalledTimes(0);
    expect(server.agreed()).toBe(0);
  });
});
