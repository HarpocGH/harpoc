import { EventEmitter } from "node:events";
import type { ClientRequest, IncomingMessage } from "node:http";
import type { RequestOptions } from "node:https";

/** `request` of `node:http` and `node:https` in the one form the SDK's client calls. */
export type HttpTransport = (
  options: RequestOptions,
  answer: (res: IncomingMessage) => void,
) => ClientRequest;

export interface StoodInRequest {
  method: string | undefined;
  headers: RequestOptions["headers"];
  body: string | undefined;
}

export interface StoodInAnswer {
  status: number;
  /** Sent as JSON. */
  payload: unknown;
}

/**
 * A `request` for a suite's mock of `node:https`: `answered` is called with the URL and the rest of
 * each request once its handshake is over, and what it returns is the answer, what it throws the
 * request's error. Its socket names no key exchange, so a client that requires one sends nothing.
 */
export function httpsStandIn(
  answered: (url: string, request: StoodInRequest) => StoodInAnswer,
): HttpTransport {
  return (options, answer) => {
    const req = new EventEmitter();
    const port = options.port ? `:${String(options.port)}` : "";
    const url = `https://${String(options.hostname)}${port}${String(options.path)}`;
    const connected = new Promise<void>((resolve) => {
      setImmediate(() => {
        const socket = new EventEmitter();
        req.emit("socket", socket);
        resolve();
        socket.emit("secureConnect");
      });
    });
    const end = async (body?: string): Promise<void> => {
      await connected;
      let given: StoodInAnswer;
      try {
        given = answered(url, { method: options.method, headers: options.headers, body });
      } catch (err) {
        req.emit("error", err);
        return;
      }
      req.emit("finish");
      const res = Object.assign(new EventEmitter(), { statusCode: given.status, complete: true });
      answer(res as unknown as IncomingMessage);
      res.emit("data", Buffer.from(JSON.stringify(given.payload)));
      res.emit("end");
    };
    return Object.assign(req, {
      setSocketKeepAlive: () => undefined,
      destroy: () => undefined,
      end: (body?: string) => void end(body),
    }) as unknown as ClientRequest;
  };
}
