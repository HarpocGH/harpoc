import { execFile } from "node:child_process";
import { createServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";

const PROXY_VARIABLE = /^(?:https?_proxy|no_proxy|all_proxy|node_use_env_proxy)$/i;
const PROBE_TIMEOUT_MS = 20_000;
const PROXY_ANSWER = JSON.stringify({ data: [] });

export interface ProxyRecorder {
  /** `http://127.0.0.1:<port>`, for `HTTP_PROXY` and `HTTPS_PROXY`. */
  url: string;
  /**
   * Every request line the proxy was sent, a `CONNECT`'s and the first one inside its tunnel, with
   * ` (authorization)` where the request carried that header, and `TLS hello` for a tunnel that
   * opens with one; no header's value.
   */
  seen: string[];
  close: () => Promise<void>;
}

/**
 * A loopback proxy that records what reaches it: it opens every `CONNECT` tunnel, answers the
 * first request inside it, or one sent to it in absolute form, `200` with an empty `data` list,
 * and closes a tunnel that opens with a TLS hello.
 */
export async function startProxyRecorder(): Promise<ProxyRecorder> {
  const seen: string[] = [];
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => undefined);
    let head = Buffer.alloc(0);
    let tunnel = false;
    const onData = (chunk: Buffer): void => {
      if (tunnel && head.length === 0 && chunk[0] === 0x16) {
        seen.push("TLS hello");
        socket.destroy();
        return;
      }
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end === -1) return;
      const [line = "", ...fields] = head.subarray(0, end).toString("latin1").split("\r\n");
      head = Buffer.alloc(0);
      const carried = fields.some((field) => /^authorization:/i.test(field));
      seen.push(carried ? `${line} (authorization)` : line);
      if (!tunnel && line.startsWith("CONNECT ")) {
        tunnel = true;
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        return;
      }
      socket.off("data", onData);
      socket.end(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n" +
          `content-length: ${String(Buffer.byteLength(PROXY_ANSWER))}\r\nconnection: close\r\n\r\n` +
          PROXY_ANSWER,
      );
    };
    socket.on("data", onData);
  });
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${String(port)}`,
    seen,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

/**
 * `base` without a proxy variable of any spelling, then `NODE_USE_ENV_PROXY=1`, `HTTP_PROXY` and
 * `HTTPS_PROXY` at `proxyUrl` and `NO_PROXY` empty.
 */
export function envProxyEnv(
  proxyUrl: string,
  base: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(base)) {
    if (value !== undefined && !PROXY_VARIABLE.test(key)) env[key] = value;
  }
  return {
    ...env,
    NODE_USE_ENV_PROXY: "1",
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    NO_PROXY: "",
  };
}

export interface EnvProxyProbe {
  /** A plain child node under the variable sent `fetch` or `node:http`'s global agent to the proxy. */
  installed: boolean;
  /** The class names in undici's global-dispatcher slots `.1` and `.2` at the child's start, `null` for an empty one. */
  slots: [string | null, string | null];
}

const PROBE_CHILD = [
  'import { request } from "node:http";',
  "const slot = (n) => {",
  '  const held = globalThis[Symbol.for("undici.globalDispatcher." + n)];',
  "  return held === undefined ? null : (held?.constructor?.name ?? typeof held);",
  "};",
  "const slots = [slot(1), slot(2)];",
  "const target = process.env.PROBE_TARGET;",
  'await fetch(target + "/fetch").then((res) => res.arrayBuffer(), () => undefined);',
  "await new Promise((resolve) => {",
  '  const req = request(target + "/global-agent", (res) => {',
  "    res.resume();",
  '    res.on("end", resolve);',
  '    res.on("error", resolve);',
  "  });",
  '  req.on("error", resolve);',
  "  req.end();",
  "});",
  "process.stdout.write(JSON.stringify(slots));",
].join("\n");

/**
 * What node installs for `NODE_USE_ENV_PROXY`, judged by what it does: a child node under the
 * variable, the proxy a recorder of its own, sends `fetch` and a request on `node:http`'s global
 * agent to the recorder's own address. Each reaches the recorder either way, so `installed` is
 * whether one came as a proxy's request — a `CONNECT` or an absolute-form target —, whatever class
 * either dispatcher slot holds.
 */
export async function probeEnvProxy(): Promise<EnvProxyProbe> {
  const recorder = await startProxyRecorder();
  try {
    const stdout = await new Promise<string>((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", PROBE_CHILD],
        {
          env: { ...envProxyEnv(recorder.url), PROBE_TARGET: recorder.url },
          timeout: PROBE_TIMEOUT_MS,
          windowsHide: true,
        },
        (err, out) => {
          if (err === null) resolve(out);
          else reject(err);
        },
      );
    });
    return {
      installed: recorder.seen.some((line) => /^(?:CONNECT |[A-Z]+ http:\/\/)/.test(line)),
      slots: JSON.parse(stdout) as [string | null, string | null],
    };
  } finally {
    await recorder.close();
  }
}

/** A row's skip reason where the probe found nothing node installs for the variable, else `undefined`. */
export function envProxySkipReason(probe: EnvProxyProbe): string | undefined {
  if (probe.installed) return undefined;
  const [first, second] = probe.slots;
  return `node ${process.version} sends neither fetch nor node:http's global agent to the proxy under NODE_USE_ENV_PROXY=1 (undici's dispatcher slots: ${first ?? "empty"}, ${second ?? "empty"})`;
}
