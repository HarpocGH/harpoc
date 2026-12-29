import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { TLSSocket } from "node:tls";

// A process of its own: on the client's event loop the reset never comes ahead of what node says of
// the write. Reads each request whole and resets its connection without an answer.
const [scheme, certPath, keyPath] = process.argv.slice(2);
const pair =
  scheme === "https" ? { cert: readFileSync(certPath), key: readFileSync(keyPath) } : undefined;
let whole = 0;

const server = createServer((raw) => {
  const stream = pair === undefined ? raw : new TLSSocket(raw, { isServer: true, ...pair });
  raw.on("error", () => undefined);
  stream.on("error", () => undefined);
  let head = "";
  let missing;
  stream.on("data", (chunk) => {
    let body = chunk.length;
    if (missing === undefined) {
      head += chunk.toString("latin1");
      const end = head.indexOf("\r\n\r\n");
      if (end === -1) return;
      missing = Number(/\r\ncontent-length: (\d+)\r\n/i.exec(head)?.[1] ?? 0);
      body = head.length - end - 4;
    }
    missing -= body;
    if (missing > 0) return;
    whole += 1;
    raw.resetAndDestroy();
  });
});
server.listen(0, "127.0.0.1", () => process.send({ port: server.address().port }));
process.on("message", () => process.send({ whole }));
process.on("disconnect", () => process.exit(0));
