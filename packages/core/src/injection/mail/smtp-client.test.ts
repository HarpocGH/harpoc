import { connect as netConnect } from "node:net";
import type { Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import type { MockInstance } from "vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { handedOut, resetHandedOut } from "../../__fixtures__/plaintext-recorder.js";
import { writesCalledBack } from "../__fixtures__/socket-writes.js";
import { sendSmtp } from "./smtp-client.js";
import { createPinnedLookup } from "../http-injector.js";
import type { SmtpSendOptions } from "./smtp-client.js";
import { getFixtureCaPem, FIXTURE_HOST, startFakeSmtp } from "./__fixtures__/fake-smtp-server.js";
import type { FakeSmtp, SmtpScript } from "./__fixtures__/fake-smtp-server.js";
import { allZero, expectAbsent, expectVaultError } from "@harpoc/test-utils";

vi.mock("../../crypto/plaintext.js", async (importOriginal) =>
  (await import("../../__fixtures__/plaintext-recorder.js")).plaintextRecorder(importOriginal),
);

vi.mock("node:net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:net")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

vi.mock("node:tls", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:tls")>();
  return { ...actual, connect: vi.fn(actual.connect) };
});

const MESSAGE =
  [
    "From: sender@harpoc.local",
    "To: rcpt@example.com",
    "Subject: hello",
    "",
    "a normal line",
    ".leading-dot must be stuffed",
    "trailing",
  ].join("\r\n") + "\r\n";

const servers: FakeSmtp[] = [];

async function fake(script: SmtpScript): Promise<FakeSmtp> {
  const srv = await startFakeSmtp(script);
  servers.push(srv);
  return srv;
}

function optsFor(srv: FakeSmtp, overrides: Partial<SmtpSendOptions> = {}): SmtpSendOptions {
  return {
    host: FIXTURE_HOST,
    port: srv.port,
    address: "127.0.0.1",
    lookup: createPinnedLookup(new Map()),
    security: "starttls",
    auth: { kind: "password", username: "u", password: "hunter2secret" },
    envelope: { from: "sender@harpoc.local", recipients: ["rcpt@example.com"] },
    message: MESSAGE,
    timeoutMs: 5_000,
    tls: { ca: getFixtureCaPem() },
    pqKeyExchange: false,
    ...overrides,
  };
}

const PLAIN_CRED = Buffer.from("\0u\0hunter2secret").toString("base64");
const AUTH_PASSWORD = "hunter2secret";
const ACCESS_TOKEN = "tok-abc-123";
const AUTH_OR_PASSWORD_PATTERN = /AUTH|hunter2/i;
const XOAUTH2_USER = "user@x.test";
const SMTP_USER = "zq-smtp-login-user";
const LOGIN_LINE_BYTES = {
  PLAIN: `AUTH PLAIN ${Buffer.from(`\0${SMTP_USER}\0${AUTH_PASSWORD}`).toString("base64")}\r\n`
    .length,
  LOGIN: `${Buffer.from(AUTH_PASSWORD).toString("base64")}\r\n`.length,
  XOAUTH2:
    `AUTH XOAUTH2 ${Buffer.from(`user=${XOAUTH2_USER}\x01auth=Bearer ${ACCESS_TOKEN}\x01\x01`).toString("base64")}\r\n`
      .length,
};

afterEach(async () => {
  resetHandedOut();
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

describe("sendSmtp — credential never crosses the plaintext leg", () => {
  it("STARTTLS: no AUTH bytes ever appear on the plaintext leg", async () => {
    const srv = await fake({ starttls: true, authMechanisms: ["PLAIN"] });
    await sendSmtp(
      optsFor(srv, {
        security: "starttls",
        auth: { kind: "password", username: "u", password: "hunter2secret" },
      }),
    );
    const plain = srv.wire().plaintext.toString("latin1");
    expectAbsent(plain, PLAIN_CRED);
    expect(plain).not.toMatch(/AUTH/i);
    expect(srv.wire().postTls.toString("latin1")).toContain("AUTH PLAIN");
    expect(srv.wire().postTls.toString("latin1")).toContain(`AUTH PLAIN ${PLAIN_CRED}`);
  });

  it("server without STARTTLS → SMTP_STARTTLS_UNAVAILABLE, zero credential bytes sent", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"] });
    await expect(sendSmtp(optsFor(srv, { security: "starttls" }))).rejects.toMatchObject({
      code: "SMTP_STARTTLS_UNAVAILABLE",
    });
    const plain = srv.wire().plaintext.toString("latin1");
    expect(AUTH_OR_PASSWORD_PATTERN.test(plain)).toBe(false);
    expect(srv.wire().postTls.length).toBe(0);
  });

  it("security tls + tls:false (the audited opt-out): AUTH PLAIN goes over the plaintext leg, nothing is upgraded", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"], plaintextAuth: true });
    const result = await sendSmtp(optsFor(srv, { security: "tls", tls: false }));
    expect(result).toEqual({ accepted: 1, messageId: null });
    expect(srv.wire().plaintext.toString("latin1")).toContain(`AUTH PLAIN ${PLAIN_CRED}`);
    expect(srv.wire().postTls.length).toBe(0);
  });

  it("security starttls + tls:false still upgrades and writes no credential on the plaintext leg", async () => {
    const srv = await fake({ starttls: true, authMechanisms: ["PLAIN"], plaintextAuth: true });
    await expect(
      sendSmtp(optsFor(srv, { security: "starttls", tls: false })),
    ).rejects.toMatchObject({
      code: "SMTP_DELIVERY_FAILED",
    });
    const plain = srv.wire().plaintext.toString("latin1");
    expectAbsent(plain, PLAIN_CRED);
    expect(plain).toContain("STARTTLS");
    expect(plain).not.toMatch(/AUTH/i);
  });
});

describe("sendSmtp — delivery over TLS", () => {
  it("implicit TLS happy path: EHLO → AUTH PLAIN → MAIL → RCPT → DATA (dot-stuffed) → QUIT", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"], implicitTls: true });
    const result = await sendSmtp(optsFor(srv, { security: "tls" }));
    expect(result).toEqual({ accepted: 1, messageId: null });

    const post = srv.wire().postTls.toString("latin1");
    expect(srv.wire().plaintext.length).toBe(0);
    expect(post).toContain(`AUTH PLAIN ${PLAIN_CRED}`);
    expect(post).toContain("MAIL FROM:<sender@harpoc.local>");
    expect(post).toContain("RCPT TO:<rcpt@example.com>");
    expect(post).toMatch(/\r\nDATA\r\n/);
    expect(post).toContain("..leading-dot must be stuffed");
    expect(post).toContain("QUIT");
  });

  it("STARTTLS upgrade then AUTH PLAIN over the secure leg", async () => {
    const srv = await fake({ starttls: true, authMechanisms: ["PLAIN"] });
    const result = await sendSmtp(optsFor(srv, { security: "starttls" }));
    expect(result).toEqual({ accepted: 1, messageId: null });

    const plain = srv.wire().plaintext.toString("latin1");
    expect(plain).toContain("STARTTLS");
    expect(plain).not.toMatch(/AUTH/i);
    expect(srv.wire().postTls.toString("latin1")).toContain(`AUTH PLAIN ${PLAIN_CRED}`);
  });

  it("multiple recipients: each gets its own RCPT TO and all are counted", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"], implicitTls: true });
    const result = await sendSmtp(
      optsFor(srv, {
        security: "tls",
        envelope: { from: "s@harpoc.local", recipients: ["a@x.test", "b@x.test", "c@x.test"] },
      }),
    );
    expect(result.accepted).toBe(3);
    const post = srv.wire().postTls.toString("latin1");
    expect(post).toContain("RCPT TO:<a@x.test>");
    expect(post).toContain("RCPT TO:<b@x.test>");
    expect(post).toContain("RCPT TO:<c@x.test>");
  });

  it("falls back to AUTH LOGIN when PLAIN is not advertised", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["LOGIN"], implicitTls: true });
    await sendSmtp(optsFor(srv, { security: "tls" }));
    const post = srv.wire().postTls.toString("latin1");
    expectAbsent(post, AUTH_PASSWORD);
    expect(post).toContain("AUTH LOGIN");
    expect(post).toContain(Buffer.from("u").toString("base64"));
    expect(post).toContain(Buffer.from(AUTH_PASSWORD).toString("base64"));
  });

  it("XOAUTH2 sends the SASL bearer blob and no other credential form", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["XOAUTH2"], implicitTls: true });
    await sendSmtp(
      optsFor(srv, {
        security: "tls",
        auth: { kind: "xoauth2", username: "user@x.test", accessToken: "tok-abc-123" },
      }),
    );
    const blob = Buffer.from("user=user@x.test\x01auth=Bearer tok-abc-123\x01\x01").toString(
      "base64",
    );
    const post = srv.wire().postTls.toString("latin1");
    expectAbsent(post, ACCESS_TOKEN);
    expect(post).toContain(`AUTH XOAUTH2 ${blob}`);
  });
});

const LARGE_MESSAGE = "a line of a large message, well past what one socket write takes\r\n".repeat(
  128 * 1024,
);

describe("sendSmtp — a DATA larger than one socket write reaches the server as written", () => {
  it.each([
    {
      leg: "the audited plaintext opt-out",
      script: { starttls: false, authMechanisms: ["PLAIN"], plaintextAuth: true },
      wire: "plaintext",
    },
    {
      leg: "implicit TLS",
      script: { starttls: false, authMechanisms: ["PLAIN"], implicitTls: true },
      wire: "postTls",
    },
  ] as const)("over $leg, byte for byte", async ({ script, wire }) => {
    const srv = await fake({ ...script, authMechanisms: [...script.authMechanisms] });

    const result = await sendSmtp(
      optsFor(srv, {
        security: "tls",
        message: LARGE_MESSAGE,
        ...(wire === "plaintext" ? { tls: false } : {}),
      }),
    );

    expect(result).toEqual({ accepted: 1, messageId: null });
    const payload = Buffer.from(`DATA\r\n${LARGE_MESSAGE}.\r\nQUIT\r\n`, "latin1");
    const received = srv.wire()[wire];
    expect(received.subarray(received.length - payload.length).equals(payload)).toBe(true);
  });
});

describe("sendSmtp — failures fold to SMTP_DELIVERY_FAILED", () => {
  it("5xx on RCPT → SMTP_DELIVERY_FAILED naming the host origin only", async () => {
    const srv = await fake({
      starttls: false,
      authMechanisms: ["PLAIN"],
      implicitTls: true,
      rcpt: "fail",
    });
    const err = await expectVaultError(
      () => sendSmtp(optsFor(srv, { security: "tls" })),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );
    expectAbsent(err.message, AUTH_PASSWORD);
    expect(err.message).toContain(FIXTURE_HOST);
  });

  it("5xx on AUTH also folds to SMTP_DELIVERY_FAILED", async () => {
    const srv = await fake({
      starttls: false,
      authMechanisms: ["PLAIN"],
      implicitTls: true,
      auth: "fail",
    });
    await expect(sendSmtp(optsFor(srv, { security: "tls" }))).rejects.toMatchObject({
      code: "SMTP_DELIVERY_FAILED",
    });
  });

  it("a ballooning banner line is refused at the read cap", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"], banner: "flood" });
    await expectVaultError(
      () => sendSmtp(optsFor(srv, { security: "starttls" })),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );
  });

  it("honors timeoutMs when the server never greets", async () => {
    const srv = await fake({ starttls: false, authMechanisms: ["PLAIN"], banner: "silent" });
    await expectVaultError(
      () => sendSmtp(optsFor(srv, { security: "starttls", timeoutMs: 300 })),
      ErrorCode.SMTP_DELIVERY_FAILED,
    );
  });
});

describe("sendSmtp — every line goes out from a buffer of the client's own, zero once the call settles", () => {
  let from: MockInstance<typeof Buffer.from>;

  beforeEach(() => {
    resetHandedOut();
    from = vi.spyOn(Buffer, "from");
  });

  afterEach(() => {
    from.mockRestore();
  });

  /** The calls of the spy that took the password, the user, the token or a text that holds one of them. */
  function credentialCopies(): unknown[][] {
    return (from.mock.calls as unknown[][]).filter(
      (args) =>
        typeof args[0] === "string" &&
        [AUTH_PASSWORD, ACCESS_TOKEN, SMTP_USER].some((needle) =>
          (args[0] as string).includes(needle),
        ),
    );
  }

  it.each([
    { login: "AUTH PLAIN", mechanism: "PLAIN", answer: "ok" },
    { login: "AUTH LOGIN", mechanism: "LOGIN", answer: "ok" },
    { login: "AUTH XOAUTH2", mechanism: "XOAUTH2", answer: "ok" },
    { login: "AUTH PLAIN answered 535", mechanism: "PLAIN", answer: "fail" },
  ] as const)("$login", async ({ mechanism, answer }) => {
    const srv = await fake({
      starttls: false,
      implicitTls: true,
      authMechanisms: [mechanism],
      auth: answer,
    });
    const auth: SmtpSendOptions["auth"] =
      mechanism === "XOAUTH2"
        ? { kind: "xoauth2", username: XOAUTH2_USER, accessToken: ACCESS_TOKEN }
        : { kind: "password", username: SMTP_USER, password: AUTH_PASSWORD };
    const send = sendSmtp(optsFor(srv, { security: "tls", auth }));
    if (answer === "fail") {
      await expectVaultError(() => send, ErrorCode.SMTP_DELIVERY_FAILED);
    } else {
      await send;
    }
    await new Promise((resolve) => setImmediate(resolve));

    const handed = handedOut();
    expect(handed.map((bytes) => bytes.length)).toContain(LOGIN_LINE_BYTES[mechanism]);
    expect(handed.map(allZero)).toEqual(handed.map(() => true));
    expect(credentialCopies()).toHaveLength(0);
  });
});

describe("sendSmtp — a write still pending when the connection is reset is zeroed in its callback", () => {
  it.each([
    {
      leg: "the audited plaintext opt-out",
      script: { starttls: false, authMechanisms: ["PLAIN"], plaintextAuth: true },
      plaintext: true,
    },
    {
      leg: "implicit TLS",
      script: { starttls: false, authMechanisms: ["PLAIN"], implicitTls: true },
      plaintext: false,
    },
  ] as const)(
    "over $leg, a DATA the server resets on its first bytes: every buffer handed out zero once node has called back the writes it held",
    async ({ script, plaintext }) => {
      const srv = await fake({
        ...script,
        authMechanisms: [...script.authMechanisms],
        resetInData: true,
      });
      resetHandedOut();

      await expectVaultError(
        () =>
          sendSmtp(
            optsFor(srv, {
              security: "tls",
              message: LARGE_MESSAGE,
              ...(plaintext ? { tls: false } : {}),
            }),
          ),
        ErrorCode.SMTP_DELIVERY_FAILED,
      );
      const socket = (plaintext ? vi.mocked(netConnect) : vi.mocked(tlsConnect)).mock.results.at(-1)
        ?.value as Socket;
      expect(await writesCalledBack(socket)).toBe(true);

      const handed = handedOut();
      expect(handed.map((bytes) => bytes.length)).toContain(LARGE_MESSAGE.length + ".\r\n".length);
      expect(handed.map(allZero)).toEqual(handed.map(() => true));
    },
  );
});
