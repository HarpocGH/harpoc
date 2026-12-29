import type { Socket } from "node:net";
import { createSecureContext } from "node:tls";
import type { SecureContext, TLSSocket } from "node:tls";
import {
  ErrorCode,
  PQ_TLS_GROUPS,
  PQ_TLS_MIN_VERSION,
  TLS_GROUP_NAME_PATTERN,
  VaultError,
  isPqHandshakeRefusal,
  isPqTlsGroup,
  vaultText,
} from "@harpoc/shared";
import { buildConnector } from "undici";

/**
 * A Node that cannot build the pair is refused here, before a site dials: `tls.connect` would throw
 * OpenSSL's text.
 */
export function pqTlsOptions(): { ecdhCurve: string; minVersion: typeof PQ_TLS_MIN_VERSION } {
  const pair = { ecdhCurve: PQ_TLS_GROUPS, minVersion: PQ_TLS_MIN_VERSION } as const;
  try {
    createSecureContext({ ...pair, ca: [] });
  } catch {
    throw VaultError.pqKeyExchangeRequired("node");
  }
  return pair;
}

/** For a driver that takes a `secureContext`: node ignores `ca`, `ecdhCurve` and `minVersion` beside one. */
export function pqSecureContext(ca?: string | Buffer | Array<string | Buffer>): SecureContext {
  return createSecureContext({ ca, ...pqTlsOptions() });
}

function groupNameOf(socket: TLSSocket): unknown {
  return (socket.getEphemeralKeyInfo() as { name?: unknown } | null)?.name;
}

export function assertPqGroup(socket: TLSSocket): void {
  let agreed: boolean;
  try {
    agreed = socket.getProtocol() === PQ_TLS_MIN_VERSION && isPqTlsGroup(groupNameOf(socket));
  } catch {
    agreed = false;
  }
  if (!agreed) throw VaultError.pqKeyExchangeRequired("refused");
}

/**
 * The one reading of the requirement, so that what the connector enforces the classifier labels.
 * A truthy member of an untyped caller counts: read more strictly, the connector would fail open.
 */
function requiresPqKeyExchange(use: { pqKeyExchange: boolean }): boolean {
  return Boolean(use.pqKeyExchange);
}

/** `mongodb` puts the handshake's error two causes down; one more stands for a wrapper around it. */
const MAX_CAUSES = 3;

/**
 * Without the requirement there is none: a client that allows TLS 1.2 meets the same failures for
 * other reasons. One of any other shape is `undefined` too, so that it keeps its site's code.
 */
export function pqRefusalIn(err: unknown, use: { pqKeyExchange: boolean }): VaultError | undefined {
  try {
    if (!requiresPqKeyExchange(use)) return undefined;
    let failure = err;
    for (let causes = 0; causes <= MAX_CAUSES; causes += 1) {
      if (failure instanceof VaultError && failure.code === ErrorCode.PQ_KEY_EXCHANGE_REQUIRED) {
        return failure;
      }
      if (isPqHandshakeRefusal(failure)) return VaultError.pqKeyExchangeRequired("refused");
      failure = (failure as { cause?: unknown } | null | undefined)?.cause;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export interface TlsFacts {
  tls_version?: "TLSv1.2" | "TLSv1.3";
  tls_group?: string;
}

interface Negotiated {
  version: TlsFacts["tls_version"];
  /** `null`: an exchange that names no group; `undefined`: no exchange took place. */
  group: string | null | undefined;
}

function negotiatedOn(socket: Socket): Negotiated {
  try {
    const tls = socket as TLSSocket;
    const version = tls.getProtocol();
    if (version !== "TLSv1.2" && version !== "TLSv1.3") return { version: undefined, group: null };
    // A resumed TLS 1.2 session exchanges no key, and OpenSSL names its curve by an alias there
    // (`x25519`, `secp256r1`) that no full handshake answers.
    if (version === "TLSv1.2" && tls.isSessionReused()) return { version, group: undefined };
    const name = groupNameOf(tls);
    const recordable = typeof name === "string" && TLS_GROUP_NAME_PATTERN.test(name);
    return { version, group: recordable ? name : null };
  } catch {
    return { version: undefined, group: null };
  }
}

export class TlsWitness {
  private first: Negotiated | undefined;
  private disagreed = false;
  private refused: VaultError | undefined;

  /** A socket without TLS disagrees with one that has it: the facts never speak for a plain leg. */
  note(socket: Socket): void {
    const next = negotiatedOn(socket);
    const { first } = this;
    if (first === undefined) this.first = next;
    else if (first.version !== next.version) this.disagreed = true;
    else if (next.group === undefined) return;
    else if (first.group === undefined) this.first = next;
    else if (first.group?.toLowerCase() !== next.group?.toLowerCase()) this.disagreed = true;
  }

  /** undici's WebSocket hides why a connection failed; its site reads the refusal here. */
  refuse(err: VaultError): void {
    this.refused = err;
  }

  facts(): TlsFacts {
    if (this.disagreed || this.first?.version === undefined) return {};
    const { version, group } = this.first;
    return { tls_version: version, ...(group ? { tls_group: group } : {}) };
  }

  refusal(): VaultError | undefined {
    return this.refused;
  }
}

/**
 * undici dials a WebSocket again, with this field, where the server picked `h2` and speaks no
 * WebSocket over it; the type of the call's options does not name it.
 */
function asksForHttp1(call: object): boolean {
  return "allowH2" in call && call.allowH2 === false;
}

/** undici's own connector takes both of a call's fields when it is built, so there is one for each. */
interface Connectors {
  any: buildConnector.connector;
  http1: buildConnector.connector;
}

export function vaultConnector(
  options: buildConnector.BuildOptions & { secureContext?: never },
  use: { pqKeyExchange: boolean; witness?: TlsWitness },
): buildConnector.connector {
  if (options.secureContext !== undefined) {
    throw VaultError.invalidInput(
      vaultText`A vault connector takes no secureContext, beside which node ignores ca, ecdhCurve and minVersion`,
    );
  }
  const { witness } = use;
  const pqKeyExchange = requiresPqKeyExchange(use);
  const dialled = pqKeyExchange ? { ...options, ...pqTlsOptions() } : options;
  const connectorsAt = (socketPath?: string): Connectors => ({
    any: buildConnector({ socketPath, ...dialled }),
    http1: buildConnector({ socketPath, ...dialled, allowH2: false }),
  });
  const direct = connectorsAt();
  const atSocket = new Map<string, Connectors>();
  const connectorFor = (call: buildConnector.Options): buildConnector.connector => {
    let connectors = direct;
    if (typeof call.socketPath === "string") {
      connectors = atSocket.get(call.socketPath) ?? connectorsAt(call.socketPath);
      atSocket.set(call.socketPath, connectors);
    }
    return asksForHttp1(call) ? connectors.http1 : connectors.any;
  };

  return (call, callback) => {
    const refuse = (refusal: VaultError): void => {
      witness?.refuse(refusal);
      callback(refusal, null);
    };
    if (pqKeyExchange && call.protocol !== "https:") {
      queueMicrotask(() => refuse(VaultError.pqKeyExchangeRequired("context")));
      return;
    }
    // Handed on though its type is void: undici cancels a pending connect through the socket.
    return connectorFor(call)(call, (...[err, socket]) => {
      if (err !== null) {
        const refusal = pqRefusalIn(err, { pqKeyExchange });
        if (refusal === undefined) callback(err, null);
        else refuse(refusal);
        return;
      }
      witness?.note(socket);
      if (pqKeyExchange) {
        try {
          assertPqGroup(socket as TLSSocket);
        } catch (refusal) {
          socket.destroy();
          refuse(refusal as VaultError);
          return;
        }
      }
      callback(null, socket);
    });
  };
}
