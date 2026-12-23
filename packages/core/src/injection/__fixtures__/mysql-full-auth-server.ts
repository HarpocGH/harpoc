import { constants, createPublicKey, privateDecrypt } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const CERTS = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "__fixtures__", "certs");
const PRIVATE_KEY_PEM = readFileSync(join(CERTS, "rsa-key.pem"), "utf8");
const PUBLIC_KEY_PEM = createPublicKey(PRIVATE_KEY_PEM).export({ type: "spki", format: "pem" });

const PLUGIN = "caching_sha2_password";
const SCRAMBLE = Buffer.from("abcdefghijklmnopqrst", "latin1");

const CAPABILITY = {
  LONG_PASSWORD: 0x1,
  CONNECT_WITH_DB: 0x8,
  PROTOCOL_41: 0x200,
  SECURE_CONNECTION: 0x8000,
  PLUGIN_AUTH: 0x80000,
};

const AUTH_MORE_DATA = 0x01;
const PERFORM_FULL_AUTHENTICATION = 0x04;
const REQUEST_PUBLIC_KEY = 0x02;
const COM_QUIT = 0x01;
const COM_QUERY = 0x03;

const OK = Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]);

export interface MysqlFullAuthServer {
  port: number;
  /** How often a client asked for the server's public key. */
  keyRequests: number;
  /** One entry for each password a client sent under the key: whether it was the account's. */
  passwords: boolean[];
  /** The statements of the sessions that opened. */
  statements: string[];
  close(): Promise<void>;
}

function greeting(): Buffer {
  const capabilities = Buffer.alloc(4);
  capabilities.writeUInt32LE(Object.values(CAPABILITY).reduce((all, flag) => all | flag));
  return Buffer.concat([
    Buffer.from([0x0a]),
    Buffer.from("8.4.0\0", "latin1"),
    Buffer.from([1, 0, 0, 0]),
    SCRAMBLE.subarray(0, 8),
    Buffer.from([0]),
    capabilities.subarray(0, 2),
    Buffer.from([0x2d]),
    Buffer.from([0x02, 0x00]),
    capabilities.subarray(2, 4),
    Buffer.from([SCRAMBLE.length + 1]),
    Buffer.alloc(10),
    SCRAMBLE.subarray(8),
    Buffer.from([0]),
    Buffer.from(`${PLUGIN}\0`, "latin1"),
  ]);
}

function framed(sequence: number, payload: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUIntLE(payload.length, 0, 3);
  header[3] = sequence & 0xff;
  return Buffer.concat([header, payload]);
}

function decrypted(ciphertext: Buffer): string {
  const masked = privateDecrypt(
    { key: PRIVATE_KEY_PEM, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" },
    ciphertext,
  );
  const plain = masked.map((byte, i) => byte ^ SCRAMBLE.readUInt8(i % SCRAMBLE.length));
  return Buffer.from(plain).toString("utf8");
}

/**
 * A server that holds no cached password for its account, as one is after a
 * restart, so every login needs the full authentication. It records whether a
 * password was the account's, never the password.
 */
export async function startMysqlFullAuthServer(password: string): Promise<MysqlFullAuthServer> {
  const sockets = new Set<Socket>();
  const state: MysqlFullAuthServer = {
    port: 0,
    keyRequests: 0,
    passwords: [],
    statements: [],
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };

  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined);
    let phase: "login" | "key" | "password" | "session" = "login";

    const answer = (sequence: number, payload: Buffer): void => {
      socket.write(framed(sequence + 1, payload));
    };

    const onPacket = (sequence: number, payload: Buffer): void => {
      if (phase === "login") {
        phase = "key";
        answer(sequence, Buffer.from([AUTH_MORE_DATA, PERFORM_FULL_AUTHENTICATION]));
        return;
      }
      if (phase === "key") {
        if (payload.length !== 1 || payload[0] !== REQUEST_PUBLIC_KEY) {
          socket.destroy();
          return;
        }
        state.keyRequests += 1;
        phase = "password";
        answer(
          sequence,
          Buffer.concat([Buffer.from([AUTH_MORE_DATA]), Buffer.from(PUBLIC_KEY_PEM)]),
        );
        return;
      }
      if (phase === "password") {
        const matches = decrypted(payload) === `${password}\0`;
        state.passwords.push(matches);
        if (!matches) {
          socket.destroy();
          return;
        }
        phase = "session";
        answer(sequence, OK);
        return;
      }
      if (payload[0] === COM_QUIT) {
        socket.end();
        return;
      }
      if (payload[0] === COM_QUERY) state.statements.push(payload.toString("utf8", 1));
      answer(sequence, OK);
    };

    let pending = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      while (pending.length >= 4) {
        const end = 4 + pending.readUIntLE(0, 3);
        if (pending.length < end) return;
        const packet = pending.subarray(0, end);
        pending = pending.subarray(end);
        onPacket(packet.readUInt8(3), packet.subarray(4));
      }
    });

    socket.write(framed(0, greeting()));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  state.port = (server.address() as AddressInfo).port;
  return state;
}
