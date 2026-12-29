import type { ImapAction, ImapResult, InjectionPolicy, TextPart, VaultText } from "@harpoc/shared";
import {
  ActionType,
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_IMAP_MAILBOX,
  MIN_REDACTABLE_FRAGMENT,
  VaultError,
  echoField,
  token,
  vaultText,
} from "@harpoc/shared";
import type { HostPortTarget } from "./allowlist.js";
import { matchesHostPortAllowlist } from "./allowlist.js";
import { passError } from "./error-pass.js";
import { DEFAULT_IMAP_PORT, splitHostPort, targetPort, targetText } from "./host-port.js";
import type {
  ImapAuth,
  ImapConnectOptions,
  ImapFetchParts,
  ImapMessage,
  ImapOperationNames,
  ImapSearchCriteria,
} from "./mail/imap-client.js";
import { pinnedHostLookup } from "./http-injector.js";
import { ImapClient } from "./mail/imap-client.js";
import { mapStringLeavesTracked, redactValues } from "./output-sanitizer.js";
import type { TlsWitness } from "./pq-tls.js";
import type { MailTlsConfig } from "./smtp-injector.js";
import { validateHostPort } from "./url-validator.js";

/**
 * Per-secret mail TLS connection config, reused verbatim from the SMTP
 * injector (same `mail` connection-config group). IMAP is implicit-TLS only
 * (imap-client.ts), so only the `{ ca }` override is meaningful.
 * A `tls: false` opt-out is **refused by the engine before this injector is
 * reached**: a config the vault cannot honor refuses rather than
 * being silently reinterpreted. The defensive drop below stands for a direct
 * `executeImapAction` caller that bypasses the engine — it can only ever
 * strengthen TLS, never weaken it.
 */
export type ImapTlsConfig = MailTlsConfig;

/** OAuth material for the XOAUTH2 auth arm — resolved by the engine, never here. */
export interface ImapOAuth {
  accessToken: string;
  username: string;
}

/**
 * The operation-shaped half of an {@link ImapResult}: `search` fills `uids`,
 * `fetch` fills `messages`, the mutating kinds fill `affected` — exactly one
 * per operation, which the `?: never` exclusions make a compile-time
 * invariant rather than a convention. The injector wraps it with the
 * `type`/`operation` discriminants to form the wire result.
 */
export type ImapOperationFields =
  | { uids: number[]; messages?: never; affected?: never }
  | { messages: ImapMessage[]; uids?: never; affected?: never }
  | { affected: number; uids?: never; messages?: never };

/**
 * Metadata-only audit projection of an IMAP operation. Names the host as sent
 * and the port a dial uses (`targetPort`), the selected mailbox, the operation
 * kind and the number of UIDs/messages the result touched — never message
 * content or a credential.
 */
export interface ImapAuditDetails {
  host?: string;
  port?: number;
  mailbox: string;
  operation?: string;
  uid_count: number;
  /** XOAUTH2 identity from the action's `account` — present on the OAuth arm only. */
  auth_account?: string;
  /** Present only when the credential redaction changed the fetched content. */
  sanitized?: true;
}

/**
 * Result of a full run: the wire result, the audit projection the engine
 * writes, and whether the credential redaction changed any fetched content.
 * `sanitized` rides the engine's success audit row only — {@link ImapResult}
 * stays byte-identical.
 */
export interface ImapExecution {
  result: ImapResult;
  auditDetails: ImapAuditDetails;
  sanitized: boolean;
}

/**
 * The subset of `ImapClient`'s public surface the injector drives. `ImapClient`
 * itself satisfies this structurally (duck typing) — its private constructor
 * means a test double can only ever be a plain object shaped like this, never
 * a real instance, which is exactly the DI seam this interface exists for.
 */
export interface ImapClientLike {
  select(mailbox: string, readOnly: boolean): Promise<{ exists: number }>;
  searchUids(criteria: ImapSearchCriteria, named?: ImapOperationNames): Promise<number[]>;
  fetch(uids: number[], parts: ImapFetchParts, named?: ImapOperationNames): Promise<ImapMessage[]>;
  store(
    uids: number[],
    addFlags: string[],
    removeFlags: string[],
    named?: ImapOperationNames,
  ): Promise<number>;
  move(uids: number[], targetMailbox: string): Promise<number>;
  copy(uids: number[], targetMailbox: string): Promise<number>;
  expunge(): Promise<number>;
  logout(): Promise<void>;
}

/**
 * Injectable dependencies: a fake `connectImap` for the connect seam, so a
 * refusal-ordering test can prove no socket ever opens (mirrors
 * `SmtpInjectorDeps`'s `sendSmtp`).
 */
export interface ImapInjectorDeps {
  connectImap?: (opts: ImapConnectOptions) => Promise<ImapClientLike>;
}

/** The four operation kinds that mutate mailbox state — refused outright
 * under `imap_read_only` (policy field). */
const MUTATION_KINDS = new Set<ImapAction["operation"]["kind"]>([
  "store",
  "move",
  "copy",
  "expunge",
]);

const OPERATION_KINDS = new Set<ImapAction["operation"]["kind"]>([
  "search",
  "fetch",
  ...MUTATION_KINDS,
]);

/** The number of UIDs/messages a result actually touched — the sole source of
 * `ImapAuditDetails.uid_count`. */
function resultUidCount(result: ImapOperationFields): number {
  if (result.uids !== undefined) return result.uids.length;
  if (result.messages !== undefined) return result.messages.length;
  return result.affected;
}

/** The action's `mailbox`, the schema's default where an unparsed caller left it out. */
function imapMailboxOf(action: ImapAction): string {
  const sent: unknown = action.mailbox;
  return sent === undefined ? DEFAULT_IMAP_MAILBOX : (sent as string);
}

/**
 * Builds the metadata-only audit projection for an IMAP operation. Pure — the
 * engine or the injector itself calls it once the result is known.
 * Takes only the operation-shaped half, so the engine's zeroed refusal
 * projections (`{ affected: 0 }`) need no discriminants to describe an attempt
 * that produced no result at all.
 */
export function buildImapAuditDetails(
  action: ImapAction,
  result: ImapOperationFields,
): ImapAuditDetails {
  const operation: unknown = action.operation;
  const kind: unknown =
    typeof operation === "object" && operation !== null
      ? (operation as { kind?: unknown }).kind
      : undefined;
  const port = targetPort(action.host, action.port, DEFAULT_IMAP_PORT);
  return {
    ...(typeof action.host === "string" ? { host: action.host } : {}),
    ...(port === undefined ? {} : { port }),
    mailbox: imapMailboxOf(action),
    ...(typeof kind === "string" ? { operation: kind } : {}),
    uid_count: resultUidCount(result),
    ...(action.account !== undefined ? { auth_account: action.account } : {}),
  };
}

/**
 * IMAP injector (request-mediated). Turns a schema-validated
 * `ImapAction` into a sequence of IMAP commands over a fresh connection,
 * enforcing — in this exact, load-bearing order — the `imap_read_only` policy
 * gate (BEFORE any socket opens, since a refused mutation must never touch the
 * network), the target host allowlist, then SSRF pre-flight with address
 * pinning. The mailbox is always SELECTed/EXAMINEd according to the operation:
 * `search`/`fetch` always use EXAMINE (`readOnly: true`) regardless of the
 * policy value — a read must never risk setting `\Seen` as a side effect —
 * while a mutation (only reachable when `imap_read_only` is false) uses
 * SELECT. Every throw leaves the injector with the credential stripped
 * (`passError`), and every fetched message's header/text content is
 * redacted the same way before it is returned, so a credential planted in a
 * message body never reaches the model.
 *
 * The credential is injected at the auth arm only: an OAuth access token
 * drives XOAUTH2, otherwise the secret value (`username:password`) drives the
 * password arm. `ImapClient.command()` holds a single response waiter, so
 * every IMAP command this injector issues is awaited in turn — never fired
 * concurrently on the same connection.
 */
export class ImapInjector {
  private readonly connectImap: NonNullable<ImapInjectorDeps["connectImap"]>;

  constructor(deps: ImapInjectorDeps = {}) {
    this.connectImap = deps.connectImap ?? ((opts) => ImapClient.connect(opts));
  }

  async run(
    action: ImapAction,
    secretValue: string,
    policy: InjectionPolicy,
    connection: ImapTlsConfig | undefined,
    oauth: ImapOAuth | undefined,
    signal?: AbortSignal,
    witness?: TlsWitness,
  ): Promise<ImapExecution> {
    // Redaction material captured up front so it is available on every throw
    // path (mirrors the SMTP injector: origin-only, credential stripped).
    const material = redactionMaterial(secretValue, oauth);
    try {
      return await this.execute(
        action,
        secretValue,
        policy,
        connection,
        oauth,
        material,
        signal,
        witness,
      );
    } catch (err) {
      throw passError(err, material);
    }
  }

  private async execute(
    action: ImapAction,
    secretValue: string,
    policy: InjectionPolicy,
    connection: ImapTlsConfig | undefined,
    oauth: ImapOAuth | undefined,
    material: string[],
    signal: AbortSignal | undefined,
    witness: TlsWitness | undefined,
  ): Promise<ImapExecution> {
    const split = resolveHostPort(action);
    const { host, port, target } = split;
    const kind = action.operation.kind;
    const isMutation = MUTATION_KINDS.has(kind);

    // 1. imap_read_only gate — BEFORE any socket. A refused mutation never
    //    reaches connectImap.
    if (policy.imap_read_only && isMutation) {
      throw VaultError.imapMutationNotAllowed(token(kind, OPERATION_KINDS));
    }

    // 2. Host allowlist (deny-by-default, atop the mandatory SSRF floor).
    if (!matchesHostPortAllowlist(split, policy.host_allowlist)) {
      throw VaultError.hostNotAllowed(target);
    }

    // The engine refuses such a use before the decrypt; a caller of the injector alone meets it here.
    if (policy.pq_key_exchange && connection?.tls === false) {
      throw VaultError.pqKeyExchangeRequired("context");
    }

    // 3. SSRF pre-flight: reject private/internal targets and pin the dialed
    //    address so the socket cannot be re-resolved (TLS identity stays
    //    bound to the logical host — mirrors the database/SMTP injectors).
    const validated = await validateHostPort(host, port, { parts: echoField(action, "host") });
    if (signal?.aborted) throw VaultError.vaultLocked();
    const pinnedAddress = validated.resolvedAddress;
    const lookup = pinnedHostLookup(validated);

    // 4. Auth arm (credential injected here only).
    const auth = buildAuth(secretValue, oauth);

    // 5. Connect + authenticate.
    const timeoutMs = action.timeout_ms ?? DEFAULT_HTTP_TIMEOUT_MS;
    const tls = imapTls(connection);
    const client = await this.connectImap({
      host,
      port,
      origin: target,
      address: pinnedAddress,
      lookup,
      auth,
      timeoutMs,
      ...(tls !== undefined ? { tls } : {}),
      pqKeyExchange: policy.pq_key_exchange,
      witness,
    });

    try {
      // 6. SELECT/EXAMINE: reads always EXAMINE (readOnly), regardless of
      //    policy — a mutation only ever reaches here when imap_read_only is
      //    false, so its SELECT is always read-write.
      const isReadOp = !isMutation;
      const readOnly = policy.imap_read_only || isReadOp;
      await client.select(imapMailboxOf(action), readOnly);

      // 7. Dispatch the single operation (sequential — one command in flight
      //    per connection), then wrap its operation-shaped fields in the wire
      //    discriminants.
      const { fields, sanitized } = await this.runOperation(client, action, material);

      return {
        result: { type: ActionType.IMAP, operation: kind, ...fields },
        auditDetails: buildImapAuditDetails(action, fields),
        sanitized,
      };
    } finally {
      try {
        await client.logout();
      } catch {
        // best-effort teardown; do not mask the operation's own outcome
      }
    }
  }

  private async runOperation(
    client: ImapClientLike,
    action: ImapAction,
    material: string[],
  ): Promise<{ fields: ImapOperationFields; sanitized: boolean }> {
    const operation = action.operation;
    switch (operation.kind) {
      case "search": {
        const criteria: ImapSearchCriteria = {
          unseen: operation.unseen,
          since: operation.since,
          from: operation.from,
          subject: operation.subject,
          text: operation.text,
        };
        const uids = await client.searchUids(criteria, {
          since: echoField(action, "operation", "since"),
        });
        return { fields: { uids }, sanitized: false };
      }
      case "fetch": {
        const messages = await client.fetch(operation.uids, operation.parts, {
          parts: echoField(action, "operation", "parts"),
        });
        const redacted = redactMessages(messages, material);
        return { fields: { messages: redacted.messages }, sanitized: redacted.sanitized };
      }
      case "store": {
        const addFlags = operation.add_flags ?? [];
        const removeFlags = operation.remove_flags ?? [];
        const affected = await client.store(operation.uids, addFlags, removeFlags, {
          addFlags: flagParts(action, "add_flags", addFlags),
          removeFlags: flagParts(action, "remove_flags", removeFlags),
        });
        return { fields: { affected }, sanitized: false };
      }
      case "move": {
        const affected = await client.move(operation.uids, operation.target_mailbox);
        return { fields: { affected }, sanitized: false };
      }
      case "copy": {
        const affected = await client.copy(operation.uids, operation.target_mailbox);
        return { fields: { affected }, sanitized: false };
      }
      case "expunge": {
        const affected = await client.expunge();
        return { fields: { affected }, sanitized: false };
      }
      default: {
        const exhaustive: never = operation;
        throw VaultError.invalidInput(
          vaultText`unsupported IMAP operation: ${token((exhaustive as { kind: unknown }).kind, OPERATION_KINDS)}`,
        );
      }
    }
  }
}

/**
 * Executes a schema-validated IMAP action with an injected credential. The
 * engine resolves the OAuth token (when the secret is OAuth-typed)
 * and the mail TLS connection config, then calls this. Returns the wire
 * result; the audit projection is available via {@link buildImapAuditDetails}
 * or the richer {@link ImapInjector.run}.
 */
export async function executeImapAction(
  action: ImapAction,
  secretValue: string,
  policy: InjectionPolicy,
  connection: ImapTlsConfig | undefined,
  oauth: ImapOAuth | undefined,
): Promise<ImapResult> {
  const { result } = await new ImapInjector().run(action, secretValue, policy, connection, oauth);
  return result;
}

/** Split `host` (which may embed `:port`) and an optional explicit port. */
function resolveHostPort(action: ImapAction): HostPortTarget & { target: VaultText } {
  const hostField: unknown = action.host;
  if (typeof hostField !== "string") {
    throw VaultError.invalidInput(vaultText`host must be a string`);
  }
  const { host, port, defaultPort, embedsPort } = splitHostPort(
    action.host,
    action.port,
    DEFAULT_IMAP_PORT,
    VaultError.invalidInput,
  );
  return { host, port, defaultPort, target: targetText(action, embedsPort, port) };
}

function flagParts(
  action: ImapAction,
  field: "add_flags" | "remove_flags",
  flags: readonly string[],
): TextPart[] {
  return Array.from(flags, (_flag, index) => echoField(action, "operation", field, index));
}

/** XOAUTH2 when an OAuth token is present, else the `username:password` arm. */
function buildAuth(secretValue: string, oauth: ImapOAuth | undefined): ImapAuth {
  if (oauth) {
    return { kind: "xoauth2", username: oauth.username, accessToken: oauth.accessToken };
  }
  const i = secretValue.indexOf(":");
  if (i < 0) {
    throw VaultError.invalidInput(vaultText`IMAP secret must be in 'username:password' form`);
  }
  return {
    kind: "password",
    username: secretValue.slice(0, i),
    password: secretValue.slice(i + 1),
  };
}

/** `false` is not honored for IMAP (implicit-TLS only; the engine refuses it
 * outright before reaching here) — only the `{ ca }` override is meaningful;
 * anything else maps to "use default system CAs". */
function imapTls(connection: ImapTlsConfig | undefined): { ca?: string } | undefined {
  const tls = connection?.tls;
  return tls ? tls : undefined;
}

/**
 * The sensitive strings to strip from any thrown error message or fetched
 * message content. XOAUTH2 → the access token; password arm → the password,
 * plus the username when it reaches the shared floor (MIN_REDACTABLE_FRAGMENT),
 * below which redacting it would shred unrelated text.
 */
function redactionMaterial(secretValue: string, oauth: ImapOAuth | undefined): string[] {
  if (oauth) return [oauth.accessToken];
  const i = secretValue.indexOf(":");
  if (i < 0) return [secretValue];
  const password = secretValue.slice(i + 1);
  const user = secretValue.slice(0, i);
  return user.length >= MIN_REDACTABLE_FRAGMENT ? [password, user] : [password];
}

/**
 * Redact every string leaf (headers, text, envelope fields) of every fetched
 * message. A credential planted in a message body — the mail-context analog
 * of a database row or an HTTP response body carrying it back — is redacted
 * the same way those channels are.
 */
function redactMessages(
  messages: ImapMessage[],
  material: string[],
): { messages: ImapMessage[]; sanitized: boolean } {
  const redactOne = (s: string): string => redactValues(s, material);
  const walked = mapStringLeavesTracked(messages, redactOne, 0);
  return { messages: walked.value as ImapMessage[], sanitized: walked.changed };
}
