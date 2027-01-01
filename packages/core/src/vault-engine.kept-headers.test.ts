import { mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CallerContext, InjectionPolicyInput, KeptResponseHeaders } from "@harpoc/shared";
import { AuditEventType, ErrorCode, proxySocketCaller, SecretStatus } from "@harpoc/shared";
import { expectAbsent, expectVaultError } from "@harpoc/test-utils";
import { VaultEngine } from "./vault-engine.js";
import type { ProxyOutcome, ProxyTarget } from "./vault-engine.js";
import { callerOf, elsewhere, heldAt } from "./__fixtures__/caller-ends.js";
import { makeApiKey, registerAgents, secretUseRows, storeOf } from "./__fixtures__/engine-seams.js";
import { proxyCaller } from "./__fixtures__/proxy-suite.js";
import { internals } from "./__fixtures__/render-suite.js";
import { expectUnwritten } from "./__fixtures__/unwritten-row.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./crypto/key-hierarchy.js", async (importOriginal) =>
  (await import("./__fixtures__/name-index-stub.js")).nameIndexHeldStub(importOriginal),
);

const HANDLE = "secret://gh";
const TARGET: ProxyTarget = { method: "GET", origin: "https://api.github.com", path: "/user" };
const BASE_POLICY: InjectionPolicyInput = {
  url_allowlist: ["https://api.github.com/*"],
  proxy: true,
};
const ENTRIES = ["x-ratelimit-*", "retry-after", "s*", "p*"];
const REMAINING = "remaining-4711-of-5000";
const RESET = "reset-at-1767225600";
const UNNAMED_VALUE = "unnamed-value-9c1d";
const COOKIE_VALUE = "session-cookie-77ab";
const PROXY_VALUE = "proxy-auth-value-31ff";
const FIRST_VALUE = "first-value-0001";
const LATER_VALUE = "later-value-0002";
const CTOR_VALUE = "constructor-value-5e21";
const PROTO_VALUE = "proto-value-77d0";
const FITS = "é".repeat(512);
const TOO_LONG = `${"é".repeat(512)}a`;
const KILOBYTE_LESS_FOUR = "v".repeat(1020);
const KEPT = { handle: HANDLE, kept: "response_headers" };
const STORE_FAULT = "SQLITE_IOERR: disk I/O error";

type Headers = Readonly<Record<string, string>>;

let tempDir: string;
let engine: VaultEngine;
let secretId: string;
const opened: VaultEngine[] = [];

const ALICE = proxyCaller("alice");
const ALICE_SOCKET = proxySocketCaller("alice", ["gh"], "socket");
const ALICE_TOOL: CallerContext = { ...ALICE, principal_type: "tool" };
const EMPTY = { headers: {}, omitted: [] };

function grant(principalId: string, permissions: ("use" | "read")[]): void {
  registerAgents(engine, principalId);
  engine.grantPolicy({ secretId, principalType: "agent", principalId, permissions }, "test-admin");
}

/** The engine's records, read through the house's cast to its private fields. */
const records = (): Map<string, unknown> =>
  internals<{ keptHeaderRecords: Map<string, unknown> }>(engine).keptHeaderRecords;

/** One brokered request of `caller` whose lease completes with `outcome`. */
async function brokered(caller: CallerContext, outcome: ProxyOutcome): Promise<void> {
  const lease = await engine.resolveForProxy(HANDLE, caller, TARGET);
  lease.complete(outcome);
}

/** One brokered request of `caller` answered `status` with `headers`. */
async function answered(caller: CallerContext, headers: Headers, status = 200): Promise<void> {
  await brokered(caller, { status, sanitized: false, headers });
}

const read = (caller: CallerContext = ALICE): Promise<KeptResponseHeaders> =>
  engine.keptResponseHeaders(HANDLE, caller);

/** The `secret.read` rows of the kept-header reads, oldest first. */
function keptReadRows() {
  return engine
    .queryAudit({ eventType: AuditEventType.SECRET_READ })
    .filter((row) => row.detail?.["kept"] === "response_headers")
    .reverse();
}

/** `count` header names under `prefix`, numbered from `from` and padded to two digits, each holding `value`. */
function numbered(prefix: string, count: number, value: string, from = 0): Record<string, string> {
  const headers: Record<string, string> = {};
  for (let i = from; i < from + count; i += 1) {
    headers[`${prefix}${String(i).padStart(2, "0")}`] = value;
  }
  return headers;
}

beforeEach(async () => {
  tempDir = join(tmpdir(), `harpoc-kept-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  mkdirSync(tempDir, { recursive: true });
  engine = new VaultEngine({
    dbPath: join(tempDir, "test.vault.db"),
    sessionPath: join(tempDir, "session.json"),
  });
  await engine.initVault("password");
  secretId = await makeApiKey(engine, "gh", "ghp-kept-credential-1");
  await engine.setInjectionPolicy(HANDLE, { ...BASE_POLICY, kept_response_headers: ENTRIES });
  grant("alice", ["use"]);
});

afterEach(async () => {
  for (const other of opened.splice(0)) await other.destroy();
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("resolveForProxy — the lease's keptHeaders", () => {
  it("carries the policy's kept_response_headers, frozen", async () => {
    const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);

    expect(lease.keptHeaders).toStrictEqual(ENTRIES);
    expect(Object.isFrozen(lease.keptHeaders)).toBe(true);
  });

  it("is absent where the policy names none", async () => {
    await engine.setInjectionPolicy(HANDLE, BASE_POLICY);

    const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);

    expect("keptHeaders" in lease).toBe(false);
  });
});

describe("keptResponseHeaders — the record a lease's close writes", () => {
  it("keeps a named header's value, in lower case, with the time and the status of the answer that carried it", async () => {
    const before = Date.now();
    await answered(ALICE, { "X-RateLimit-Remaining": REMAINING, "retry-after": "30" }, 429);
    const after = Date.now();

    const kept = await read();

    const remaining = kept.headers["x-ratelimit-remaining"];
    expect(remaining?.value).toBe(REMAINING);
    expect(remaining?.status).toBe(429);
    expect(remaining?.at).toBeGreaterThanOrEqual(before);
    expect(remaining?.at).toBeLessThanOrEqual(after);
    expect(Object.keys(kept.headers)).toStrictEqual(["x-ratelimit-remaining", "retry-after"]);
    expect(kept.omitted).toStrictEqual([]);
  });

  it("keeps the headers of a body cut after its head, with the status the response began with", async () => {
    await brokered(ALICE, {
      status: 200,
      error: ErrorCode.PROXY_UPSTREAM_FAILED,
      sanitized: false,
      headers: { "x-ratelimit-reset": RESET },
    });

    const kept = await read();

    expect(kept.headers["x-ratelimit-reset"]).toMatchObject({ value: RESET, status: 200 });
  });

  it("the lease's secret.use row holds no kept name and no kept value", async () => {
    await answered(ALICE, { "x-ratelimit-reset": RESET });

    const rows = secretUseRows(engine, secretId);
    expectAbsent(JSON.stringify(rows[0]?.detail), RESET, "the use row");
    expectAbsent(JSON.stringify(rows[0]?.detail), "x-ratelimit", "the use row");
    expect(rows).toHaveLength(1);
  });

  it("keeps no unnamed and no never-kept header — the unnamed one stays out once the policy names it", async () => {
    await answered(ALICE, {
      "x-unnamed": UNNAMED_VALUE,
      "set-cookie": COOKIE_VALUE,
      "proxy-authenticate": PROXY_VALUE,
      "retry-after": "30",
    });
    await engine.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      kept_response_headers: [...ENTRIES, "x-unnamed"],
    });

    const kept = await read();

    expect(Object.keys(kept.headers)).toStrictEqual(["retry-after"]);
    expect(kept.omitted).toStrictEqual([]);
  });

  it("an answer that carries none of the named headers, or no headers, or no status, changes nothing", async () => {
    await answered(ALICE, { "x-ratelimit-remaining": REMAINING }, 200);
    const first = await read();

    await answered(ALICE, { "x-unnamed": UNNAMED_VALUE }, 500);
    await brokered(ALICE, { status: 503, sanitized: false });
    await answered(ALICE, {}, 502);
    await brokered(ALICE, { error: ErrorCode.PROXY_UPSTREAM_FAILED });

    expect(await read()).toStrictEqual(first);
  });

  it("leaves out a value of 1 025 bytes and lists its name as omitted; keeps one of 1 024", async () => {
    await answered(ALICE, { "x-ratelimit-long": TOO_LONG, "x-ratelimit-fits": FITS });

    const kept = await read();

    expect(Object.keys(kept.headers)).toStrictEqual(["x-ratelimit-fits"]);
    expect(kept.headers["x-ratelimit-fits"]?.value).toBe(FITS);
    expect(kept.omitted).toStrictEqual(["x-ratelimit-long"]);
  });

  it("an omitted name whose later value fits leaves omitted and is kept; a kept name whose later value is too long goes to omitted, its earlier value not served", async () => {
    await answered(ALICE, { "x-ratelimit-a": TOO_LONG, "x-ratelimit-b": FIRST_VALUE });
    await answered(ALICE, { "x-ratelimit-a": LATER_VALUE, "x-ratelimit-b": TOO_LONG });

    const kept = await read();

    expect(Object.keys(kept.headers)).toStrictEqual(["x-ratelimit-a"]);
    expect(kept.headers["x-ratelimit-a"]?.value).toBe(LATER_VALUE);
    expect(kept.omitted).toStrictEqual(["x-ratelimit-b"]);
  });

  it("the 65th name puts out the name whose last value is the oldest", async () => {
    await answered(ALICE, numbered("x-ratelimit-", 64, FIRST_VALUE));
    await answered(ALICE, { "x-ratelimit-00": LATER_VALUE, "x-ratelimit-64": LATER_VALUE });

    const kept = await read();

    const names = Object.keys(kept.headers);
    expect(names).toHaveLength(64);
    expect(names.includes("x-ratelimit-01")).toBe(false);
    expect(names.slice(-2)).toStrictEqual(["x-ratelimit-00", "x-ratelimit-64"]);
    expect(kept.headers["x-ratelimit-00"]?.value).toBe(LATER_VALUE);
  });

  it("one answer with 64 fresh names under a `*` entry puts out every earlier name", async () => {
    await answered(ALICE, { "retry-after": "30", "x-ratelimit-reset": RESET });
    const fresh = numbered("x-ratelimit-n", 64, FIRST_VALUE);

    await answered(ALICE, fresh);

    expect(Object.keys((await read()).headers)).toStrictEqual(Object.keys(fresh));
  });

  it("counts the names toward the 8 KiB: of eight values of 1 020 bytes the oldest goes", async () => {
    await answered(ALICE, numbered("x-ratelimit-", 8, KILOBYTE_LESS_FOUR));

    const kept = await read();

    expect(Object.keys(kept.headers)).toStrictEqual(
      Object.keys(numbered("x-ratelimit-", 7, KILOBYTE_LESS_FOUR, 1)),
    );
  });

  it("lists at most 64 names as omitted, the oldest out", async () => {
    await answered(ALICE, numbered("x-ratelimit-", 65, TOO_LONG));

    const kept = await read();

    expect(kept.headers).toStrictEqual({});
    expect(kept.omitted).toStrictEqual(Object.keys(numbered("x-ratelimit-", 64, TOO_LONG, 1)));
  });

  const MALFORMED: { label: string; headers: () => unknown }[] = [
    { label: "a text", headers: () => `x-ratelimit-remaining: ${LATER_VALUE}` },
    {
      label: "an array carrying a named own property",
      headers: () => Object.assign([LATER_VALUE], { "x-ratelimit-remaining": LATER_VALUE }),
    },
    { label: "null", headers: () => null },
    {
      label: "an object whose prototype is not Object.prototype",
      headers: () =>
        Object.assign(Object.create({ inherited: true }) as object, {
          "x-ratelimit-remaining": LATER_VALUE,
        }),
    },
    {
      label: "a getter that throws",
      headers: () =>
        Object.defineProperty({ "x-ratelimit-remaining": LATER_VALUE }, "x-ratelimit-reset", {
          enumerable: true,
          get: () => {
            throw new Error("the getter failed");
          },
        }),
    },
    {
      label: "a proxy whose keys throw",
      headers: () =>
        new Proxy(
          {},
          {
            ownKeys: () => {
              throw new Error("the keys failed");
            },
          },
        ),
    },
  ];

  it.each(MALFORMED)(
    "headers that are $label carry nothing, and the close writes its row and does not throw",
    async ({ headers }) => {
      // `0*` names the index keys of a text or an array, so a dropped guard keeps one.
      await engine.setInjectionPolicy(HANDLE, {
        ...BASE_POLICY,
        kept_response_headers: [...ENTRIES, "0*"],
      });
      await answered(ALICE, { "x-ratelimit-remaining": FIRST_VALUE });
      const first = await read();
      const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);

      lease.complete({ status: 200, sanitized: false, headers: headers() as Headers });

      expect(secretUseRows(engine, secretId)).toHaveLength(2);
      expect(await read()).toStrictEqual(first);
    },
  );

  it("a name whose value is no text is read as not carried: the answer's other names are kept, its earlier value stays", async () => {
    await answered(ALICE, { "x-ratelimit-remaining": FIRST_VALUE, "x-ratelimit-reset": RESET });
    const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    const headers = {
      "x-ratelimit-remaining": LATER_VALUE,
      "x-ratelimit-reset": 5,
      "x-ratelimit-list": [RESET],
    } as unknown as Headers;

    lease.complete({ status: 201, sanitized: false, headers });

    const kept = await read();
    expect(Object.keys(kept.headers)).toStrictEqual(["x-ratelimit-reset", "x-ratelimit-remaining"]);
    expect(kept.headers["x-ratelimit-remaining"]).toMatchObject({
      value: LATER_VALUE,
      status: 201,
    });
    expect(kept.headers["x-ratelimit-reset"]).toMatchObject({ value: RESET, status: 200 });
    expect(kept.omitted).toStrictEqual([]);
  });

  it("judges a name lower-cased by the shared matcher alone: an own constructor is kept and served, an own __proto__ is never kept and reaches no prototype", async () => {
    await engine.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      kept_response_headers: [...ENTRIES, "constructor", "_*"],
    });
    await answered(ALICE, { "x-ratelimit-remaining": FIRST_VALUE });
    expect(Object.hasOwn((await read()).headers, "constructor")).toBe(false);

    await answered(
      ALICE,
      JSON.parse(`{"constructor":"${CTOR_VALUE}","__proto__":"${PROTO_VALUE}"}`) as Headers,
    );

    const kept = await read();
    expect(Object.getPrototypeOf(kept.headers)).toBe(Object.prototype);
    expect(Object.hasOwn(kept.headers, "__proto__")).toBe(false);
    expect(Object.keys(kept.headers)).toStrictEqual(["x-ratelimit-remaining", "constructor"]);
    expect(kept.headers["constructor"]?.value).toBe(CTOR_VALUE);
    expect(kept.omitted).toStrictEqual([]);
  });

  it("a lease completed after a lock, its row written by the lock, writes nothing", async () => {
    const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    await engine.lock();
    await engine.unlock("password");

    lease.complete({ status: 200, sanitized: false, headers: { "retry-after": "30" } });

    expect(await read()).toStrictEqual({ headers: {}, omitted: [] });
    const rows = secretUseRows(engine, secretId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail?.["error"]).toBe(ErrorCode.VAULT_LOCKED);
  });

  it("a lock forgets the record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    await engine.lock();
    await engine.unlock("password");

    expect(await read()).toStrictEqual({ headers: {}, omitted: [] });
  });
});

describe("keptResponseHeaders — one record a secret and principal", () => {
  it("another principal reads an empty record; the consumer whose requests drew it reads it", async () => {
    grant("bob", ["use"]);
    await answered(ALICE, { "retry-after": "30" });

    expect(await read(proxyCaller("bob"))).toStrictEqual({ headers: {}, omitted: [] });
    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });

  it("a trusted socket's consumer reads what its own requests drew", async () => {
    await answered(ALICE_SOCKET, { "retry-after": "30" });

    const kept = await read(ALICE_SOCKET);

    expect(Object.keys(kept.headers)).toStrictEqual(["retry-after"]);
    expect(keptReadRows().at(-1)?.detail).toEqual({
      ...KEPT,
      count: 1,
      interface: "proxy",
      tokenless: true,
      trusted_by: "socket",
    });
  });

  it("a token caller and the trusted socket's consumer of one agent share one record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    await answered(ALICE_SOCKET, { "x-ratelimit-reset": RESET });

    expect(Object.keys((await read(ALICE_SOCKET)).headers)).toStrictEqual([
      "retry-after",
      "x-ratelimit-reset",
    ]);
    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after", "x-ratelimit-reset"]);
  });

  it("an agent and a tool of one id hold two records", async () => {
    engine.grantPolicy(
      { secretId, principalType: "tool", principalId: "alice", permissions: ["use"] },
      "test-admin",
    );
    await answered(ALICE, { "retry-after": "30" });

    expect(await read(ALICE_TOOL)).toStrictEqual(EMPTY);
    await answered(ALICE_TOOL, { "x-ratelimit-reset": RESET });
    expect(Object.keys((await read(ALICE_TOOL)).headers)).toStrictEqual(["x-ratelimit-reset"]);
    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });

  /** `name` deleted and registered again with its `use` grant by a second engine, as `harpoc agent` does in a process of its own. */
  async function registeredAgain(name: string): Promise<void> {
    const other = await elsewhere(engine, opened);
    other.deleteAgent(name);
    other.registerAgent({ name });
    other.grantPolicy(
      { secretId, principalType: "agent", principalId: name, permissions: ["use"] },
      "test-admin",
    );
  }

  it("an agent deleted and registered again under its name reads an empty record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    await registeredAgain("alice");

    expect(await read()).toStrictEqual(EMPTY);
    await answered(ALICE, { "x-ratelimit-reset": RESET });
    expect(Object.keys((await read()).headers)).toStrictEqual(["x-ratelimit-reset"]);
  });

  it("a lease of the deleted agent completed after the new one's answer serves the new one nothing of it", async () => {
    const earlier = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    await registeredAgain("alice");
    await answered(ALICE, { "retry-after": "30" });

    earlier.complete({ status: 200, sanitized: false, headers: { "x-ratelimit-reset": RESET } });

    expect(await read()).toStrictEqual(EMPTY);
  });

  it("a lease judged for the deleted agent, its value decrypted once the name is registered again, serves the new one nothing", async () => {
    const manager = internals<{
      secretManager: { getSecretValue: (...args: unknown[]) => Promise<Uint8Array> };
    }>(engine).secretManager;
    const decrypt = manager.getSecretValue.bind(manager);
    vi.spyOn(manager, "getSecretValue").mockImplementationOnce(async (...args) => {
      await registeredAgain("alice");
      return decrypt(...args);
    });

    await answered(ALICE, { "x-ratelimit-reset": RESET });

    expect(await read()).toStrictEqual(EMPTY);
  });

  it.each([
    { wait: "its handle resolves", nth: 1 },
    { wait: "its value is read", nth: 2 },
  ])(
    "a request under a token whose agent is deleted and registered again while $wait is refused: no lease, and nothing kept for the new one",
    async ({ nth }) => {
      const caller = callerOf(engine.createToken("alice", ["use"]), "proxy");

      await expectVaultError(
        () =>
          heldAt(
            nth,
            () => answered(caller, { "x-ratelimit-reset": RESET }),
            () => registeredAgain("alice"),
          ),
        ErrorCode.TOKEN_REVOKED,
      );

      expect(records().size).toBe(0);
      expect(await read()).toStrictEqual(EMPTY);
      expect(
        secretUseRows(engine, secretId).map((row) => [row.success, row.detail?.["error"]]),
      ).toStrictEqual([[false, ErrorCode.TOKEN_REVOKED]]);
    },
  );

  it("an agent deactivated and activated again keeps its record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    const registered = storeOf(engine).getAgentByName("alice");
    vi.useFakeTimers({ now: Date.now() + 60_000, toFake: ["Date"] });
    try {
      engine.deactivateAgent("alice");
      engine.activateAgent("alice");

      const active = storeOf(engine).getAgentByName("alice");
      expect(active?.id).toBe(registered?.id);
      expect(active?.updated_at).toBeGreaterThan(registered?.updated_at as number);
      expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
      expect(Object.keys((await read(ALICE_SOCKET)).headers)).toStrictEqual(["retry-after"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a deletion in this engine drops the agent's record at once, and no other principal's", async () => {
    grant("bob", ["use"]);
    engine.grantPolicy(
      { secretId, principalType: "tool", principalId: "alice", permissions: ["use"] },
      "test-admin",
    );
    await answered(ALICE, { "retry-after": "30" });
    await answered(proxyCaller("bob"), { "retry-after": "31" });
    await answered(ALICE_TOOL, { "retry-after": "32" });
    expect(records().size).toBe(3);

    engine.deleteAgent("alice");

    expect(records().size).toBe(2);
    expect((await read(proxyCaller("bob"))).headers["retry-after"]?.value).toBe("31");
    expect((await read(ALICE_TOOL)).headers["retry-after"]?.value).toBe("32");
  });

  it("a deletion that rolls back drops nothing: the agent still reads its record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementation(() => {
      throw new Error("audit unavailable");
    });

    await expectUnwritten(() => engine.deleteAgent("alice"));

    vi.restoreAllMocks();
    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });
});

describe("keptResponseHeaders — judged against the store: a second engine on the same vault", () => {
  it("un-naming a header there forgets it at this engine's next read, its omission too; naming it again brings nothing back", async () => {
    await answered(ALICE, {
      "x-ratelimit-remaining": REMAINING,
      "x-ratelimit-long": TOO_LONG,
      "retry-after": "30",
    });
    const other = await elsewhere(engine, opened);
    await other.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      kept_response_headers: ["retry-after"],
    });

    const kept = await read();

    expect(Object.keys(kept.headers)).toStrictEqual(["retry-after"]);
    expect(kept.omitted).toStrictEqual([]);
    await other.setInjectionPolicy(HANDLE, { ...BASE_POLICY, kept_response_headers: ENTRIES });
    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });

  it("a name un-named there and named again before this engine's next read keeps its earlier value", async () => {
    await answered(ALICE, { "x-ratelimit-remaining": REMAINING });
    const other = await elsewhere(engine, opened);
    await other.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      kept_response_headers: ["retry-after"],
    });
    await other.setInjectionPolicy(HANDLE, { ...BASE_POLICY, kept_response_headers: ENTRIES });

    expect((await read()).headers["x-ratelimit-remaining"]?.value).toBe(REMAINING);
  });

  it("a lease resolved before an un-naming there still writes the name it was resolved with", async () => {
    const lease = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    const other = await elsewhere(engine, opened);
    await other.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      kept_response_headers: ["retry-after"],
    });
    lease.complete({ status: 200, sanitized: false, headers: { "x-ratelimit-reset": RESET } });
    await other.setInjectionPolicy(HANDLE, { ...BASE_POLICY, kept_response_headers: ENTRIES });

    expect((await read()).headers["x-ratelimit-reset"]?.value).toBe(RESET);
  });

  it("a rotation there forgets the record at this engine's next read", async () => {
    await answered(ALICE, { "retry-after": "30" });
    const other = await elsewhere(engine, opened);
    await other.rotateSecret(HANDLE, new Uint8Array(Buffer.from("ghp-kept-credential-2")));

    expect(await read()).toStrictEqual({ headers: {}, omitted: [] });
  });

  it("an answer after a rotation there holds only its own names: the write forgets the earlier value's record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    const other = await elsewhere(engine, opened);
    await other.rotateSecret(HANDLE, new Uint8Array(Buffer.from("ghp-kept-credential-2")));
    await answered(ALICE, { "x-ratelimit-reset": RESET });

    expect(Object.keys((await read()).headers)).toStrictEqual(["x-ratelimit-reset"]);
  });

  it("a lease resolved before a rotation there and completed after a lease resolved after it forgets the later lease's record: the read serves nothing", async () => {
    const earlier = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    const other = await elsewhere(engine, opened);
    await other.rotateSecret(HANDLE, new Uint8Array(Buffer.from("ghp-kept-credential-2")));
    const later = await engine.resolveForProxy(HANDLE, ALICE, TARGET);

    later.complete({ status: 200, sanitized: false, headers: { "retry-after": "30" } });
    earlier.complete({ status: 200, sanitized: false, headers: { "x-ratelimit-reset": RESET } });

    expect(await read()).toStrictEqual(EMPTY);
  });

  it("a lease resolved before a rotation there and completed first is forgotten by the later lease's write", async () => {
    const earlier = await engine.resolveForProxy(HANDLE, ALICE, TARGET);
    const other = await elsewhere(engine, opened);
    await other.rotateSecret(HANDLE, new Uint8Array(Buffer.from("ghp-kept-credential-2")));
    const later = await engine.resolveForProxy(HANDLE, ALICE, TARGET);

    earlier.complete({ status: 200, sanitized: false, headers: { "x-ratelimit-reset": RESET } });
    later.complete({ status: 200, sanitized: false, headers: { "retry-after": "30" } });

    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });

  it("a revocation there refuses this engine's next read SECRET_REVOKED, with its failed secret.read row, and forgets the record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    const other = await elsewhere(engine, opened);
    await other.revokeSecret(HANDLE);
    expect(records().size).toBe(1);

    await expectVaultError(() => read(), ErrorCode.SECRET_REVOKED);

    expect(records().size).toBe(0);
    const rows = keptReadRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: secretId, principal_id: "alice" });
    expect(rows[0]?.detail).toEqual({
      ...KEPT,
      error: ErrorCode.SECRET_REVOKED,
      interface: "proxy",
    });
  });

  it("the read asks nothing else of the status: an expired secret still serves its record, and the read stamps no expiry", async () => {
    await answered(ALICE, { "retry-after": "30" });
    storeOf(engine).updateSecret(secretId, { expires_at: Date.now() - 1 });

    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
    expect(storeOf(engine).getSecret(secretId)?.status).toBe(SecretStatus.ACTIVE);
    expect(engine.queryAudit({ eventType: AuditEventType.SECRET_EXPIRE })).toHaveLength(0);
  });

  it("the read asks nothing else: a proxy opt-in withdrawn there still serves the record", async () => {
    await answered(ALICE, { "retry-after": "30" });
    const other = await elsewhere(engine, opened);
    await other.setInjectionPolicy(HANDLE, {
      ...BASE_POLICY,
      proxy: false,
      kept_response_headers: ENTRIES,
    });

    expect(Object.keys((await read()).headers)).toStrictEqual(["retry-after"]);
  });
});

describe("keptResponseHeaders — the read's row and its refusals", () => {
  it("writes one secret.read row { handle, kept, count } before the answer — no name, no value", async () => {
    await answered(ALICE, { "x-ratelimit-reset": RESET, "retry-after": "30" });

    await read();

    const rows = keptReadRows();
    expectAbsent(JSON.stringify(rows[0]?.detail), RESET, "the read row");
    expectAbsent(JSON.stringify(rows[0]?.detail), "x-ratelimit-reset", "the read row");
    expectAbsent(JSON.stringify(rows[0]?.detail), "retry-after", "the read row");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: true, secret_id: secretId, principal_id: "alice" });
    expect(rows[0]?.detail).toEqual({ ...KEPT, count: 2, interface: "proxy" });
  });

  it("count is the names in headers: an omitted name is not counted", async () => {
    await answered(ALICE, { "retry-after": "30", "x-ratelimit-long": TOO_LONG });

    const kept = await read();

    expect(kept.omitted).toStrictEqual(["x-ratelimit-long"]);
    expect(keptReadRows()[0]?.detail).toEqual({ ...KEPT, count: 1, interface: "proxy" });
  });

  it("a read whose row cannot be written answers nothing", async () => {
    await answered(ALICE, { "retry-after": "30" });
    vi.spyOn(storeOf(engine), "insertAuditEvent").mockImplementationOnce(() => {
      throw new Error("audit unavailable");
    });

    let answer: unknown;
    await expectUnwritten(async () => {
      answer = await read();
    });

    expect(answer).toBeUndefined();
    expect(keptReadRows()).toHaveLength(0);
  });

  it("an empty record reads { headers: {}, omitted: [] } with count 0", async () => {
    expect(await read()).toStrictEqual({ headers: {}, omitted: [] });
    expect(keptReadRows()[0]?.detail).toEqual({ ...KEPT, count: 0, interface: "proxy" });
  });

  it("a caller-less call is INVALID_INPUT with no row", async () => {
    for (const none of [undefined, null] as unknown as CallerContext[]) {
      const err = await expectVaultError(
        () => engine.keptResponseHeaders(HANDLE, none),
        ErrorCode.INVALID_INPUT,
      );
      expect(err.message).toBe("keptResponseHeaders needs the caller of the request");
    }
    expect(keptReadRows()).toHaveLength(0);
  });

  it("a sealed vault is VAULT_LOCKED with no row", async () => {
    await engine.lock();

    await expectVaultError(() => read(), ErrorCode.VAULT_LOCKED);

    await engine.unlock("password");
    expect(keptReadRows()).toHaveLength(0);
  });

  it("a caller without a grant is told SECRET_NOT_FOUND; its failed row keeps ACCESS_DENIED and the real id", async () => {
    registerAgents(engine, "carol");

    await expectVaultError(() => read(proxyCaller("carol")), ErrorCode.SECRET_NOT_FOUND);

    const rows = keptReadRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: secretId, principal_id: "carol" });
    expect(rows[0]?.detail).toEqual({
      ...KEPT,
      required_permission: "use",
      error: ErrorCode.ACCESS_DENIED,
      interface: "proxy",
    });
  });

  it("a caller holding read and not use is told ACCESS_DENIED", async () => {
    grant("dave", ["read"]);

    await expectVaultError(() => read(proxyCaller("dave")), ErrorCode.ACCESS_DENIED);

    expect(keptReadRows()[0]?.detail?.["error"]).toBe(ErrorCode.ACCESS_DENIED);
  });

  it("an unknown handle is SECRET_NOT_FOUND with its failed row and no secret id", async () => {
    await expectVaultError(
      () => engine.keptResponseHeaders("secret://nope", ALICE),
      ErrorCode.SECRET_NOT_FOUND,
    );

    const rows = engine
      .queryAudit({ eventType: AuditEventType.SECRET_READ })
      .filter((row) => row.detail?.["kept"] === "response_headers");
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: null });
    expect(rows[0]?.detail).toEqual({
      handle: "secret://nope",
      kept: "response_headers",
      error: ErrorCode.SECRET_NOT_FOUND,
      interface: "proxy",
    });
  });

  it("a caller marked tokenless that is no trusted socket's is INVALID_INPUT with no row", async () => {
    const marked = { ...ALICE, tokenless: true as const };

    const err = await expectVaultError(() => read(marked), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("keptResponseHeaders needs a trusted socket's caller");
    expect(keptReadRows()).toHaveLength(0);
  });

  it("a caller whose tokenless getter throws is INVALID_INPUT in the read's own words, with no row", async () => {
    const unread = Object.defineProperty({ ...ALICE }, "tokenless", {
      enumerable: true,
      get: () => {
        throw new Error("the tokenless getter failed");
      },
    });

    const err = await expectVaultError(() => read(unread), ErrorCode.INVALID_INPUT);

    expect(err.message).toBe("keptResponseHeaders needs a caller whose fields can be read");
    expect(keptReadRows()).toHaveLength(0);
  });

  it.each([
    {
      at: "the handle's resolution",
      method: "getSecretsByNameHmac" as const,
      words: "the operation failed unexpectedly",
      onSecret: false,
    },
    {
      at: "the grant read",
      method: "listPoliciesByPrincipal" as const,
      words: "the kept-header read failed unexpectedly",
      onSecret: true,
    },
    {
      at: "the registry read",
      method: "getAgentByName" as const,
      words: "the kept-header read failed unexpectedly",
      onSecret: true,
    },
    {
      at: "the policy read",
      method: "getInjectionPolicy" as const,
      words: "the kept-header read failed unexpectedly",
      onSecret: true,
    },
  ])(
    "a raw store error at $at leaves as INTERNAL_ERROR in that step's words after one failed row, serving nothing",
    async ({ method, words, onSecret }) => {
      await answered(ALICE, { "retry-after": "30" });
      vi.spyOn(storeOf(engine), method).mockImplementation(() => {
        throw Object.assign(new Error(STORE_FAULT), { code: "SQLITE_IOERR" });
      });

      let answer: unknown;
      const err = await expectVaultError(async () => {
        answer = await read();
      }, ErrorCode.INTERNAL_ERROR);

      expect(err.message).toBe(words);
      expect(err.message.includes(STORE_FAULT)).toBe(false);
      expect(answer).toBeUndefined();
      vi.restoreAllMocks();
      const rows = keptReadRows();
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({
        success: false,
        secret_id: onSecret ? secretId : null,
        principal_id: "alice",
      });
      expect(rows[0]?.detail).toEqual({
        ...KEPT,
        error: ErrorCode.INTERNAL_ERROR,
        interface: "proxy",
      });
    },
  );

  it("a trusted socket's deactivated consumer is AGENT_INACTIVE with one failed row and no secret id", async () => {
    engine.deactivateAgent("alice");

    await expectVaultError(() => read(ALICE_SOCKET), ErrorCode.AGENT_INACTIVE);

    const rows = keptReadRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: null, principal_id: "alice" });
    expect(rows[0]?.detail).toEqual({
      ...KEPT,
      error: ErrorCode.AGENT_INACTIVE,
      interface: "proxy",
      tokenless: true,
      trusted_by: "socket",
    });
  });

  it("a trusted socket's unregistered consumer is AGENT_NOT_FOUND with one failed row and no secret id", async () => {
    await expectVaultError(
      () => read(proxySocketCaller("erin", ["gh"], "socket")),
      ErrorCode.AGENT_NOT_FOUND,
    );

    const rows = keptReadRows();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ success: false, secret_id: null, principal_id: "erin" });
    expect(rows[0]?.detail).toEqual({
      ...KEPT,
      error: ErrorCode.AGENT_NOT_FOUND,
      interface: "proxy",
      tokenless: true,
      trusted_by: "socket",
    });
  });
});
