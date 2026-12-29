import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { VaultEngine } from "./vault-engine.js";
import { storeOf } from "./__fixtures__/engine-seams.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);

let tempDir: string;
let engine: VaultEngine;

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-srvstart-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
});

afterEach(async () => {
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("auditServerStart", () => {
  it("writes exactly one server.start row carrying the waiver detail", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true, ttyPrompt: true });

    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row?.success).toBe(true);
    expect(row?.detail?.tokenless).toBe(true);
    expect(row?.detail?.transport).toBe("stdio");
    expect(row?.detail?.tty_prompt).toBe(true);
  });

  it("is synchronous, returning undefined with its row already written: the egress proxy's start order and the listeners' fail-closed undo of their bind rest on it", () => {
    expect(
      engine.auditServerStart({
        transport: "proxy",
        tokenless: false,
        port: 8080,
        host: "127.0.0.1",
      }),
    ).toBeUndefined();
    expect(engine.queryAudit({ eventType: AuditEventType.SERVER_START })).toHaveLength(1);
  });

  it("defaults tty_prompt to false when the caller omits it", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });

    const row = engine.queryAudit({ eventType: AuditEventType.SERVER_START })[0];
    expect(row?.detail?.tty_prompt).toBe(false);
  });

  it("writes a success:false row with the refusal code", () => {
    engine.auditServerStart({
      transport: "stdio",
      tokenless: false,
      success: false,
      error: ErrorCode.TOKEN_REQUIRED,
    });

    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(false);
    expect(rows[0]?.detail?.error).toBe(ErrorCode.TOKEN_REQUIRED);
    expect(rows[0]?.detail?.tokenless).toBe(false);
    expect(rows[0]?.detail?.tty_prompt).toBe(false);
  });

  it("omits the error key from a successful waiver row", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });

    const row = engine.queryAudit({ eventType: AuditEventType.SERVER_START })[0];
    expect(row?.success).toBe(true);
    expect(row?.detail && "error" in (row.detail as object)).toBe(false);
  });

  it("keeps the row unattributed but session-stamped", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });

    const row = engine.queryAudit({ eventType: AuditEventType.SERVER_START })[0];
    // The operator at the console is the trusted local path, not a requesting
    // principal — NULL principal columns, exactly like vault.unlock.
    expect(row?.principal_type).toBeNull();
    expect(row?.principal_id).toBeNull();
    expect(row?.secret_id).toBeNull();
    expect(row?.session_id).toEqual(expect.any(String));
    // No caller exists, so no interface tag either; transport conveys the fact.
    expect(row?.detail && "interface" in (row.detail as object)).toBe(false);
  });

  it("the audit chain stays green over the new row", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });

    const report = engine.verifyAuditChain();
    expect(report.firstBrokenId).toBeNull();
    expect(report.valid).toBe(true);
  });

  it("an exported anchor taken after the row still verifies", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });
    const anchor = engine.getAuditChainTail();
    expect(anchor).not.toBeNull();

    const report = engine.verifyAuditChain({ anchor: anchor ?? undefined });
    expect(report.valid).toBe(true);
    expect(report.anchor?.status).toBe("ok");
  });

  it("refuses on a sealed vault", async () => {
    await engine.lock();

    expect(() => engine.auditServerStart({ transport: "stdio", tokenless: true })).toThrow(
      expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }),
    );
  });

  it("propagates a failed audit write instead of swallowing it (fail-closed)", async () => {
    const store = storeOf(engine);
    const original = store.insertAuditEvent;
    store.insertAuditEvent = () => {
      throw new Error("audit log unwritable");
    };

    try {
      await expectUnwritten(() => engine.auditServerStart({ transport: "stdio", tokenless: true }));
    } finally {
      store.insertAuditEvent = original;
    }
  });
});

describe("auditServerStart on every transport", () => {
  it("a token-bearing stdio start writes tokenless: false with the subject, unattributed", () => {
    engine.auditServerStart({
      transport: "stdio",
      tokenless: false,
      subject: "agent-1",
    });
    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(rows).toHaveLength(1);
    expect(rows[0]?.success).toBe(true);
    expect(rows[0]?.principal_type).toBeNull();
    expect(rows[0]?.detail).toEqual({
      transport: "stdio",
      tokenless: false,
      tty_prompt: false,
      subject: "agent-1",
    });
  });

  it("a listener start carries its transport, port and host", () => {
    engine.auditServerStart({
      transport: "http",
      tokenless: false,
      port: 3001,
      host: "127.0.0.1",
    });
    engine.auditServerStart({
      transport: "rest",
      tokenless: false,
      port: 3000,
      host: "::1",
    });
    const byTransport = new Map(
      engine
        .queryAudit({ eventType: AuditEventType.SERVER_START })
        .map((r) => [r.detail?.transport, r.detail]),
    );
    expect(byTransport.get("http")).toEqual({
      transport: "http",
      tokenless: false,
      tty_prompt: false,
      port: 3001,
      host: "127.0.0.1",
    });
    expect(byTransport.get("rest")).toEqual({
      transport: "rest",
      tokenless: false,
      tty_prompt: false,
      port: 3000,
      host: "::1",
    });
  });

  it("an agent-socket start carries its consumer, tokenless: true, no port or host", () => {
    engine.auditServerStart({ transport: "ssh-agent", tokenless: true, consumer: "ci-bot" });
    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.principal_type).toBeNull();
    expect(row?.detail).toEqual({
      transport: "ssh-agent",
      tokenless: true,
      tty_prompt: false,
      consumer: "ci-bot",
    });
  });

  it("a trusted uid's start carries its consumer and uid beside the TCP listener's port and host", () => {
    engine.auditServerStart({
      transport: "proxy",
      tokenless: true,
      port: 8080,
      host: "127.0.0.1",
      consumer: "ci-bot",
      uid: 1001,
    });
    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.principal_type).toBeNull();
    expect(row?.detail).toEqual({
      transport: "proxy",
      tokenless: true,
      tty_prompt: false,
      port: 8080,
      host: "127.0.0.1",
      consumer: "ci-bot",
      uid: 1001,
    });
  });

  it("the waiver row keeps its exact shape", () => {
    engine.auditServerStart({
      transport: "stdio",
      tokenless: true,
      ttyPrompt: true,
    });
    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.detail).toEqual({
      transport: "stdio",
      tokenless: true,
      tty_prompt: true,
    });
  });
});

describe("auditServerStart with the egress proxy's blind-tunnel specs", () => {
  const LISTENER = {
    transport: "proxy",
    tokenless: false,
    port: 8080,
    host: "127.0.0.1",
  } as const;
  const SPEC = {
    agent: "a",
    hosts: ["*:443", "[2001:db8::1]:8443"],
    deny: ["downloads.claude.ai", "*.x.example:8443"],
    tunnels: 8,
    rate: 30,
    pq: "require",
  } as const;

  it("a TCP listener's start with passConnect of one spec writes pass_connect equal to it", () => {
    engine.auditServerStart({ ...LISTENER, passConnect: [SPEC] });

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.detail).toEqual({
      transport: "proxy",
      tokenless: false,
      tty_prompt: false,
      port: 8080,
      host: "127.0.0.1",
      pass_connect: [SPEC],
    });
  });

  it("a spec handed with a key beyond the six is written without it: agent and hosts, and deny, tunnels, rate and pq where given", () => {
    const whole = { ...SPEC, entries: [{ host: "*", port: 443 }] };
    const least = { agent: "b", hosts: ["a.example:443"], note: "handed" };

    engine.auditServerStart({ ...LISTENER, passConnect: [whole, least] });

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.detail?.pass_connect).toEqual([SPEC, { agent: "b", hosts: ["a.example:443"] }]);
  });

  it.each([
    ["without the option", {}],
    ["with an empty list", { passConnect: [] }],
  ])("a TCP listener's start %s writes no pass_connect", (_case, extra) => {
    engine.auditServerStart({ ...LISTENER, ...extra });

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect("pass_connect" in (row?.detail as object)).toBe(false);
    expect(row?.detail).toEqual({
      transport: "proxy",
      tokenless: false,
      tty_prompt: false,
      port: 8080,
      host: "127.0.0.1",
    });
  });

  it("the starts of stdio, http, rest and ssh-agent hold no pass_connect", () => {
    engine.auditServerStart({ transport: "stdio", tokenless: true });
    engine.auditServerStart({ transport: "http", tokenless: false, port: 3001, host: "::1" });
    engine.auditServerStart({ transport: "rest", tokenless: false, port: 3000, host: "::1" });
    engine.auditServerStart({ transport: "ssh-agent", tokenless: true, consumer: "ci-bot" });

    const details = engine
      .queryAudit({ eventType: AuditEventType.SERVER_START })
      .map((row) => row.detail as object);
    expect(details.map((detail) => (detail as { transport: string }).transport).sort()).toEqual([
      "http",
      "rest",
      "ssh-agent",
      "stdio",
    ]);
    for (const detail of details) expect("pass_connect" in detail).toBe(false);
  });
});

describe("auditServerStart with the egress proxy's CAs", () => {
  const LISTENER = {
    transport: "proxy",
    tokenless: false,
    port: 8080,
    host: "127.0.0.1",
  } as const;
  const DETAIL = {
    transport: "proxy",
    tokenless: false,
    tty_prompt: false,
    port: 8080,
    host: "127.0.0.1",
  };

  it.each([
    ["the primary CA alone", { algorithm: "ML-DSA-65" }, { key_algorithm: "ML-DSA-65" }],
    [
      "a classical CA beside it and its agents",
      {
        algorithm: "ML-DSA-65",
        classical: { algorithm: "EC P-384", agents: ["ci-bot", "deploy-bot"] },
      },
      {
        key_algorithm: "ML-DSA-65",
        classical: { key_algorithm: "EC P-384", agents: ["ci-bot", "deploy-bot"] },
      },
    ],
    [
      "a classical CA that has expired",
      {
        algorithm: "ML-DSA-65",
        classical: { algorithm: "EC P-384", agents: ["ci-bot"], expired: true as const },
      },
      {
        key_algorithm: "ML-DSA-65",
        classical: { key_algorithm: "EC P-384", agents: ["ci-bot"], expired: true },
      },
    ],
  ])("a TCP listener's start with proxyCa writes proxy_ca: %s", (_case, proxyCa, proxy_ca) => {
    engine.auditServerStart({ ...LISTENER, proxyCa });

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.detail).toEqual({ ...DETAIL, proxy_ca });
  });

  it("a proxyCa handed with a key beyond those it names is written without it", () => {
    const classical = { algorithm: "EC P-384", agents: ["ci-bot"], keyPem: "handed" };
    const proxyCa = { algorithm: "ML-DSA-65", certPem: "handed", classical };

    engine.auditServerStart({ ...LISTENER, proxyCa });

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect(row?.detail?.proxy_ca).toEqual({
      key_algorithm: "ML-DSA-65",
      classical: { key_algorithm: "EC P-384", agents: ["ci-bot"] },
    });
  });

  it("a TCP listener's start without the option writes no proxy_ca", () => {
    engine.auditServerStart(LISTENER);

    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_START });
    expect("proxy_ca" in (row?.detail as object)).toBe(false);
    expect(row?.detail).toEqual(DETAIL);
  });
});

describe("auditServerStop", () => {
  it("writes an unattributed server.stop row after the start, chain intact", () => {
    engine.auditServerStart({
      transport: "http",
      tokenless: false,
      port: 3001,
      host: "127.0.0.1",
    });
    engine.auditServerStop({
      transport: "http",
      tokenless: false,
      port: 3001,
      uptimeMs: 1234,
      trigger: "SIGTERM",
    });
    const [start] = engine.queryAudit({
      eventType: AuditEventType.SERVER_START,
    });
    const stops = engine.queryAudit({ eventType: AuditEventType.SERVER_STOP });
    expect(stops).toHaveLength(1);
    expect(stops[0]?.success).toBe(true);
    expect(stops[0]?.principal_type).toBeNull();
    expect(stops[0]?.detail).toEqual({
      transport: "http",
      tokenless: false,
      port: 3001,
      uptime_ms: 1234,
      trigger: "SIGTERM",
    });
    expect(stops[0]?.id).toBeGreaterThan(start?.id ?? Number.MAX_SAFE_INTEGER);
    expect(engine.verifyAuditChain().valid).toBe(true);
  });

  it("omits port for the stdio server", () => {
    engine.auditServerStop({
      transport: "stdio",
      tokenless: true,
      uptimeMs: 10,
      trigger: "transport_closed",
    });
    const [row] = engine.queryAudit({ eventType: AuditEventType.SERVER_STOP });
    expect(row?.detail).toEqual({
      transport: "stdio",
      tokenless: true,
      uptime_ms: 10,
      trigger: "transport_closed",
    });
  });

  it("an agent-socket stop names its consumer, so two sockets' stops tell apart", () => {
    for (const consumer of ["ci-bot", "deploy-bot"]) {
      engine.auditServerStop({
        transport: "ssh-agent",
        tokenless: true,
        consumer,
        uptimeMs: 5,
        trigger: "SIGTERM",
      });
    }
    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_STOP });
    expect(rows.map((row) => row.detail)).toEqual([
      {
        transport: "ssh-agent",
        tokenless: true,
        consumer: "deploy-bot",
        uptime_ms: 5,
        trigger: "SIGTERM",
      },
      {
        transport: "ssh-agent",
        tokenless: true,
        consumer: "ci-bot",
        uptime_ms: 5,
        trigger: "SIGTERM",
      },
    ]);
  });

  it("a trusted uid's stop carries its uid beside its consumer and the TCP listener's port; a stop without one stores none", () => {
    engine.auditServerStop({
      transport: "proxy",
      tokenless: true,
      port: 8080,
      consumer: "ci-bot",
      uid: 1001,
      uptimeMs: 7,
      trigger: "SIGTERM",
    });
    engine.auditServerStop({
      transport: "proxy",
      tokenless: true,
      port: 8080,
      consumer: "deploy-bot",
      uptimeMs: 7,
      trigger: "SIGTERM",
    });
    const rows = engine.queryAudit({ eventType: AuditEventType.SERVER_STOP });
    expect(rows.map((row) => row.detail)).toEqual([
      {
        transport: "proxy",
        tokenless: true,
        port: 8080,
        consumer: "deploy-bot",
        uptime_ms: 7,
        trigger: "SIGTERM",
      },
      {
        transport: "proxy",
        tokenless: true,
        port: 8080,
        consumer: "ci-bot",
        uid: 1001,
        uptime_ms: 7,
        trigger: "SIGTERM",
      },
    ]);
  });

  it("refuses on a sealed vault — the callers make it best-effort", async () => {
    await engine.lock();
    expect(() =>
      engine.auditServerStop({
        transport: "stdio",
        tokenless: true,
        uptimeMs: 1,
        trigger: "SIGINT",
      }),
    ).toThrow(expect.objectContaining({ code: ErrorCode.VAULT_LOCKED }));
  });
});
