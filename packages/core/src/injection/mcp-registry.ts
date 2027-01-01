import type { Client } from "@modelcontextprotocol/client";
import type { TextPart } from "@harpoc/shared";
import {
  AuditEventType,
  MAX_MCP_CRASH_STDERR_TAIL_CHARS,
  MAX_MCP_WRAPPER_FAILURE_CHARS,
  MCP_IDLE_SWEEP_INTERVAL_MS,
  MCP_IDLE_TTL_MS,
  MCP_SHUTDOWN_TIMEOUT_MS,
  VaultError,
  token,
  vaultText,
} from "@harpoc/shared";
import type { AuditAttribution } from "../audit/attribution.js";
import { withAttribution } from "../audit/attribution.js";
import type { AuditLogger } from "../audit/audit-logger.js";
import type { CappedOutput } from "./capped-output.js";
import { SIGNAL_WORDS } from "./error-words.js";
import { InjectionGuard } from "./injection-guard.js";
import type { IsolationDimensions } from "./isolation.js";
import type { StdioChildTransport } from "./mcp-stdio-transport.js";
import { outside, redactedHead, redactedTail } from "./output-sanitizer.js";
import type { TlsWitness } from "./pq-tls.js";

export type McpEntryState = "connecting" | "ready" | "closing";

/**
 * One live downstream MCP server connection. Holds only credential/config
 * SHA-256 fingerprints — never plaintext.
 */
export interface McpConnectionEntry {
  secretId: string;
  serverName: string;
  transportKind: "stdio" | "http";
  client: Client;
  /** Set for stdio entries — the vault-spawned child transport. */
  stdioTransport?: StdioChildTransport;
  /**
   * Optional transport-resource teardown (the HTTP entries' pinned dispatcher).
   * Idempotent; called on every teardown path — terminate, crash, seal.
   */
  dispose?: () => void;
  state: McpEntryState;
  /**
   * The plaintext credential injected into this connection, kept so the crash
   * path can redact it out of the downstream stderr tail it records. Held for
   * exactly as long as the child that already has it in its environment.
   */
  redact?: string;
  /** Set when the connection closed without a deliberate terminate. */
  crashed: boolean;
  credentialFingerprint: string;
  configFingerprint: string;
  /**
   * The isolation posture the child was spawned with: compared against
   * the policy on every call, so a dimension demanded after the spawn — from
   * this process or another — terminates and respawns the child wrapped.
   * HTTP entries carry both false; the flags do not apply to them.
   */
  isolation: IsolationDimensions;
  /** Whether the child was spawned under the policy's strict tree exit — the same backstop shape as `isolation`. */
  strictTreeExit: boolean;
  /**
   * Whether every connection this entry dials requires a post-quantum key exchange: the policy's
   * field as the call that connected had read it, never moved afterwards. False on a stdio entry.
   */
  pqKeyExchange: boolean;
  /** What the TLS connections of an HTTP entry negotiated, for the row of each call that uses it. */
  tls?: TlsWitness;
  spawnedAt: number;
  /**
   * Epoch ms of the last `acquire` that returned this entry — stamped by the
   * registry at publish and on every reuse hit, the clock the idle sweep reads.
   * A factory's value is overwritten at publish.
   */
  lastUsedAt: number;
}

export interface McpRegistryOptions {
  /** Idle bound on a live entry; `MCP_IDLE_TTL_MS` by default. */
  idleTtlMs?: number;
  /** Sweep cadence; `MCP_IDLE_SWEEP_INTERVAL_MS` by default. */
  sweepIntervalMs?: number;
}

/**
 * What tells a use that handed in its question, and no one else, that it is the older side: it
 * read a state the store no longer holds, or an ending cut the connect it waited for. The engine
 * judges the use again. Private to core: no error code, no text anyone reads.
 */
export class OlderStateSignal extends Error {
  constructor() {
    super("the use read an older state");
  }
}

/** What holds a secret's slot: one connect, from its begin until its connection's end. */
interface Slot {
  readonly connect: Promise<McpConnectionEntry>;
  entry?: McpConnectionEntry;
  /** An ending took the slot from it, or it ended what it made at its own publish. */
  cut: boolean;
}

/**
 * In-memory lifecycle table for downstream MCP servers (thesis §4.5.4):
 * spawn on first use, reuse across calls, terminate on session end — and,
 * on idleness: an entry no use has touched for the
 * idle bound is terminated, so a credential-holding child never outlives its
 * last use by more than that bound plus one sweep interval. On unexpected
 * exit the entry is removed and the crash audit-logged; respawn happens only
 * on the NEXT invocation — never automatically.
 */
export class McpConnectionRegistry {
  /** Coalesces concurrent first-use connects per secret. */
  private readonly connections = new Map<string, Slot>();
  /** Ready entries, synchronously accessible for staleness checks and seal paths. */
  private readonly live = new Map<string, McpConnectionEntry>();
  /**
   * Bumped whenever the registry is cleared wholesale (session end, seal). A
   * connect that started before the clear must not publish into the registry
   * afterwards: the seal has already walked the table, so that entry — a child
   * holding the plaintext credential — would outlive the keys that authorized
   * it with no teardown path left.
   */
  private generation = 0;
  /** Set by `killAllSync` and never cleared: a sealed registry acquires nothing again. */
  private closing = false;
  private openCloses = 0;
  private readonly idleTtlMs: number;
  private readonly sweepIntervalMs: number;
  /** Runs exactly while `live` is non-empty; `unref`'d, so it never holds the process open. */
  private sweepTimer: NodeJS.Timeout | undefined;

  constructor(
    private readonly auditLogger: AuditLogger | null,
    options: McpRegistryOptions = {},
  ) {
    this.idleTtlMs = options.idleTtlMs ?? MCP_IDLE_TTL_MS;
    this.sweepIntervalMs = options.sweepIntervalMs ?? MCP_IDLE_SWEEP_INTERVAL_MS;
  }

  /** The ready entry for a secret, if one exists (undefined while connecting). */
  get(secretId: string): McpConnectionEntry | undefined {
    return this.live.get(secretId);
  }

  /**
   * Return the live connection for a secret, or establish one via `factory`.
   * Concurrent callers coalesce onto the same connect; a failed connect frees
   * its own slot — never a successor's — so the next invocation retries fresh,
   * and a connect publishes only while the slot is still its own.
   *
   * `current` is the use's question: does the store still hold what the use
   * read? Asked ahead of a join or a seat and once more where its own connect
   * publishes, it answers false for the older side, which is then told by
   * `OlderStateSignal`, as is a use whose connect an ending cut. A caller
   * without it counts as current and never meets that signal.
   */
  async acquire(
    secretId: string,
    factory: () => Promise<McpConnectionEntry>,
    current?: () => boolean,
  ): Promise<McpConnectionEntry> {
    if (this.closing || this.openCloses > 0) throw VaultError.vaultLocked();
    if (current?.() === false) throw new OlderStateSignal();
    const existing = this.connections.get(secretId);
    if (existing) {
      const ready = this.live.get(secretId);
      if (ready) ready.lastUsedAt = Date.now();
    }
    const slot = existing ?? this.seat(secretId, factory, current);
    try {
      const entry = await slot.connect;
      if (current === undefined || !slot.cut) return entry;
    } catch (err) {
      // Only this connect's own slot is freed. A `terminate`
      // that landed while the connect was in flight already deleted it, and
      // a later `acquire` may have seated its successor there; deleting by
      // key alone evicted that successor — the class of a late close in
      // `handleClose`, through the other remover: the next call missed,
      // spawned a third child and overwrote `live`, leaving a
      // credential-bearing child in neither map.
      if (this.connections.get(secretId) === slot) this.connections.delete(secretId);
      if (current === undefined || !slot.cut) throw err;
    }
    throw new OlderStateSignal();
  }

  private seat(
    secretId: string,
    factory: () => Promise<McpConnectionEntry>,
    current: (() => boolean) | undefined,
  ): Slot {
    const slot: Slot = {
      connect: this.connect(secretId, factory, () => slot, current),
      cut: false,
    };
    this.connections.set(secretId, slot);
    return slot;
  }

  /**
   * Deliberately terminate one connection (rotation, config change). The
   * optional attribution names the principal whose call drove the teardown —
   * a vault-initiated terminate (session end, lazy expiry) passes none and
   * keeps the NULL-principal shape.
   */
  async terminate(secretId: string, reason: string, attribution?: AuditAttribution): Promise<void> {
    const slot = this.connections.get(secretId);
    if (!slot) return;
    this.connections.delete(secretId);
    slot.cut = true;

    let entry: McpConnectionEntry;
    try {
      entry = await slot.connect;
    } catch {
      return;
    }
    await this.terminateEntry(entry, reason, attribution);
  }

  /**
   * `terminate` for that one entry: where the slot is no longer its own, another ending has it in
   * hand, and what holds the slot now is its successor's — nothing is done.
   */
  async endEntry(
    entry: McpConnectionEntry,
    reason: string,
    attribution?: AuditAttribution,
  ): Promise<void> {
    if (this.connections.get(entry.secretId)?.entry !== entry) return;
    await this.terminate(entry.secretId, reason, attribution);
  }

  /**
   * `terminate` for a stdio child alone; a connection over HTTP is left as it is. What still
   * connects is waited for, since only its entry tells which of the two it is.
   */
  async terminateStdio(
    secretId: string,
    reason: string,
    attribution?: AuditAttribution,
  ): Promise<void> {
    const slot = this.connections.get(secretId);
    const entry = await slot?.connect.catch(() => undefined);
    if (entry?.transportKind !== "stdio" || this.connections.get(secretId) !== slot) return;
    await this.terminate(secretId, reason, attribution);
  }

  /** Graceful session-end teardown (lock/destroy): close all within a budget. */
  async closeAll(reason = "session_end"): Promise<void> {
    this.openCloses++;
    this.generation++;
    try {
      const entries = [...this.live.values()];
      this.connections.clear();

      if (entries.length === 0) return;

      let budgetTimer: NodeJS.Timeout | undefined;
      const budget = new Promise<void>((resolve) => {
        budgetTimer = setTimeout(resolve, MCP_SHUTDOWN_TIMEOUT_MS);
        if (budgetTimer.unref) budgetTimer.unref();
      });

      await Promise.race([
        Promise.allSettled(entries.map((entry) => this.terminateEntry(entry, reason))),
        budget,
      ]);
      if (budgetTimer) clearTimeout(budgetTimer);

      // Anything still alive after the budget is hard-killed.
      for (const entry of entries) {
        entry.stdioTransport?.killSync();
      }
      for (const entry of this.live.values()) {
        if (!entries.includes(entry)) this.killEntrySync(entry);
      }
      this.live.clear();
      this.stopSweep();
    } finally {
      this.openCloses--;
    }
  }

  /**
   * Best-effort synchronous teardown for seal paths that cannot await
   * (wipeKeys covers lock, destroy and the session-monitor expiry seal).
   */
  killAllSync(): void {
    this.closing = true;
    this.generation++;
    for (const entry of this.live.values()) {
      this.killEntrySync(entry);
    }
    this.live.clear();
    this.connections.clear();
    this.stopSweep();
  }

  /**
   * The synchronous hard teardown of one entry — the seal paths' idiom: marked
   * closing so no later hook or terminate writes a row for it, the child
   * killed, the client's close swallowed, the transport resources disposed.
   * Never awaits and writes no row.
   */
  private killEntrySync(entry: McpConnectionEntry): void {
    entry.state = "closing";
    entry.stdioTransport?.killSync();
    void entry.client.close().catch(() => undefined);
    entry.dispose?.();
  }

  private async connect(
    secretId: string,
    factory: () => Promise<McpConnectionEntry>,
    own: () => Slot,
    current: (() => boolean) | undefined,
  ): Promise<McpConnectionEntry> {
    const generation = this.generation;
    const entry = await factory();
    const slot = own();
    if (this.generation !== generation) {
      // The vault sealed (or the session ended) while this connect was in
      // flight. Tear the child down here — the same hard teardown the seal path
      // performs — instead of publishing it into a registry nothing will walk
      // again.
      this.killEntrySync(entry);
      throw VaultError.mcpConnectFailed(
        serverOf(entry),
        vaultText`vault session ended while connecting`,
      );
    }
    const seated = this.connections.get(secretId);
    if (seated !== undefined && seated !== slot) {
      // A `terminate` freed this connect's slot while it was in flight and a
      // later `acquire` seated a successor there, which completed first.
      // Publishing would overwrite the successor in `live` and
      // leave it in `connections` only, where neither the seal paths nor the
      // idle sweep walk — its child, the credential in its environment, would
      // outlive the seal. The seal branch's teardown; the pending terminate
      // sees the rejection and returns; the caller's next call reuses the
      // successor. An empty slot still publishes: the terminate that freed it
      // awaits this connect and closes it with its own row.
      this.killEntrySync(entry);
      throw VaultError.mcpConnectFailed(serverOf(entry), vaultText`superseded while connecting`);
    }
    // Where an ending has cut the slot it awaits this connect and closes it with its own row.
    if (!slot.cut && !this.holds(current, entry)) {
      this.killEntrySync(entry);
      slot.cut = true;
      throw VaultError.mcpConnectFailed(serverOf(entry), vaultText`superseded while connecting`);
    }
    entry.state = "ready";
    entry.lastUsedAt = Date.now();

    // Protocol assigns transport.onclose internally; the client-level hook is
    // the supported observation point for both crash and deliberate close.
    entry.client.onclose = () => this.handleClose(secretId, entry);
    const exit = entry.stdioTransport?.exitInfo;
    if (exit) {
      // The child exited between the handshake and this publish:
      // the transport recorded its exit and the SDK ran a close hook nobody
      // had installed yet. Published, the entry would answer every call "Not
      // connected" until the idle sweep, with no crash row. The crash path
      // instead — the row, the slot freed (its own or already empty; the slot
      // check above ran) — and the connect fails as a crash; the next call
      // reconnects fresh. A wrapper failure never reaches here: it completes
      // no handshake.
      this.handleClose(secretId, entry);
      throw VaultError.mcpServerCrashed(
        serverOf(entry),
        exit.code,
        exit.signal === null ? null : token(exit.signal, SIGNAL_WORDS),
      );
    }
    this.live.set(secretId, entry);
    slot.entry = entry;
    this.ensureSweep();

    return entry;
  }

  /** The use's question at its publish; one that throws leaves no one else to end what was made. */
  private holds(current: (() => boolean) | undefined, entry: McpConnectionEntry): boolean {
    try {
      return current?.() !== false;
    } catch (err) {
      this.killEntrySync(entry);
      throw err;
    }
  }

  private handleClose(secretId: string, entry: McpConnectionEntry): void {
    if (this.live.get(secretId) === entry) {
      this.live.delete(secretId);
    }
    // Only an UNEXPECTED close frees the slot. Every
    // deliberate teardown already removed it before this hook can run
    // (`terminate`; `closeAll` / `killAllSync`, which clear the map a connect
    // on the generation branch then finds empty; `sweepIdle` goes through
    // `terminate`), and a terminated child's 'close' can land arbitrarily
    // late — a grandchild holding its inherited pipes withholds it for its
    // whole life, which is exactly why close() settles on 'exit'.
    // Deleting then would evict the SUCCESSOR's slot: the next call would
    // miss, spawn a third child and overwrite `live`, leaving a
    // credential-bearing child in neither map, reachable by no terminate,
    // seal or sweep path. `connect` calls this hook itself for a child already
    // dead at publish; that slot is the connect's own or empty.
    if (entry.state !== "closing") this.connections.delete(secretId);
    this.stopSweepIfIdle();
    entry.dispose?.();

    if (entry.state === "closing") return;

    // Unexpected exit: mark crashed (read by in-flight call error mapping),
    // audit with exit forensics. No respawn here — next invocation reconnects.
    entry.crashed = true;
    const exit = entry.stdioTransport?.exitInfo ?? null;
    this.auditLogger?.log({
      eventType: AuditEventType.MCP_CRASH,
      secretId,
      detail: {
        server: entry.serverName,
        transport: entry.transportKind,
        exit_code: exit?.code ?? null,
        signal: exit?.signal ?? null,
        ...(exit?.wrapper_failure !== undefined ? { spawn_failed: true } : {}),
        uptime_ms: Date.now() - entry.spawnedAt,
        stderr_tail: this.sanitizedStderrTail(entry),
      },
      success: false,
    });
  }

  /**
   * The row is written before the entry is forgotten and the teardown runs in a
   * finally, so a throwing write still tears the child down and surfaces.
   */
  private async terminateEntry(
    entry: McpConnectionEntry,
    reason: string,
    attribution?: AuditAttribution,
  ): Promise<void> {
    if (entry.state === "closing") return;
    entry.state = "closing";

    try {
      this.auditLogger?.log(
        withAttribution(
          {
            eventType: AuditEventType.MCP_TERMINATE,
            secretId: entry.secretId,
            detail: {
              server: entry.serverName,
              transport: entry.transportKind,
              reason,
              uptime_ms: Date.now() - entry.spawnedAt,
            },
            success: true,
          },
          attribution,
        ),
      );
    } finally {
      if (this.live.get(entry.secretId) === entry) {
        this.live.delete(entry.secretId);
      }
      this.stopSweepIfIdle();
      try {
        await entry.client.close();
      } catch {
        entry.stdioTransport?.killSync();
      } finally {
        entry.dispose?.();
      }
    }
  }

  private ensureSweep(): void {
    if (this.sweepTimer) return;
    this.sweepTimer = setInterval(() => this.sweepIdle(), this.sweepIntervalMs);
    if (this.sweepTimer.unref) this.sweepTimer.unref();
  }

  private stopSweep(): void {
    if (!this.sweepTimer) return;
    clearInterval(this.sweepTimer);
    this.sweepTimer = undefined;
  }

  private stopSweepIfIdle(): void {
    if (this.live.size === 0) this.stopSweep();
  }

  /**
   * The idle bound: a ready entry no `acquire` has returned for
   * `idleTtlMs` is terminated with reason `idle`, unattributed — a
   * vault-initiated teardown like session end. A call in flight is never
   * older than the per-invocation ceiling (300 s), well inside the
   * ten-minute default, and the stamp is taken at acquire, so the sweep never
   * ends a child mid-call. Entries still connecting are left to `connect`.
   */
  private sweepIdle(): void {
    const now = Date.now();
    for (const entry of [...this.live.values()]) {
      if (entry.state !== "ready") continue;
      if (now - entry.lastUsedAt < this.idleTtlMs) continue;
      void this.terminate(entry.secretId, "idle").catch(() => undefined);
    }
  }

  /**
   * The crash row's stderr tail. A server that logs its own environment writes the credential
   * there, and the row is durable and served to admin-scoped MCP clients, which have no other
   * path to a value: the pattern guard alone knows no arbitrary credential, so the ring is first
   * redacted against the value this child was handed.
   */
  private sanitizedStderrTail(entry: McpConnectionEntry): string | undefined {
    const ring = entry.stdioTransport?.stderrTail;
    const raw = ring?.toString();
    if (!ring || !raw) return undefined;
    return patternSanitizedTail(ring.redacted(entry.redact ? [entry.redact] : []).text, raw.length);
  }
}

function serverOf(entry: McpConnectionEntry): string | TextPart {
  return entry.redact === undefined ? entry.serverName : outside(entry.serverName, [entry.redact]);
}

/**
 * The job wrapper's failure line of a stdio child's standard error, for the
 * thrown `VaultError` message that reaches the model as tool-result text and
 * the REST client as an error body — a surface no result-shaped redaction
 * sees, and a line a payload that fakes the wrapper's marker pair chooses. The
 * ring is redacted first and the line taken from that text: split, trimmed or
 * cut first, a value that holds a line feed, ends in white space at the line's
 * end or lies across the cut would leave a part.
 */
export function sanitizeWrapperFailureLine(ring: CappedOutput, redact: string): string {
  const redacted = ring.redacted([redact]).text;
  const line = (redacted.split(/\r?\n/, 1)[0] ?? redacted).trim();
  return new InjectionGuard().sanitize(redactedHead(line, MAX_MCP_WRAPPER_FAILURE_CHARS));
}

/**
 * The tail is cut from the redacted text: cut first, a value across the cut's front would leave
 * its end. A text no longer than the tail is returned whole, however long its redaction.
 */
function patternSanitizedTail(redacted: string, rawChars: number): string {
  const tail =
    rawChars > MAX_MCP_CRASH_STDERR_TAIL_CHARS
      ? redactedTail(redacted, MAX_MCP_CRASH_STDERR_TAIL_CHARS)
      : redacted;
  return new InjectionGuard().sanitize(tail);
}
