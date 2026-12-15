import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * A listener's start row is written before the listener can serve a connection: the bind helper
 * `listen` resolves in `server.listen`'s callback, `startListener` goes from its bind through its
 * row's arguments to `recordStart` with no `await`, and `recordStart` calls the engine's synchronous
 * `auditServerStart`, so the event loop does not turn between the bind and the row. A row put off
 * into a `.then`, a timer or another callback, and a bind helper that settles through an event
 * emitted later, are not seen here.
 */
const SOURCE = readFileSync(new URL("./proxy.ts", import.meta.url), "utf8");

const BIND = "await listen(";
const ROW = "recordStart(";
const AFTER_ROW = "\n    } catch";
const AWAIT = /\bawait\b/;
const DEFERS =
  /\bawait\b|\.then\(|\bsetImmediate\b|\bsetTimeout\b|\bsetInterval\b|\bnextTick\b|\bqueueMicrotask\b/g;
const OWN_RESOLVE = /(?<![\w$.])resolve\(\)/;

const TCP_PORT = "boundPort = (server.address() as AddressInfo).port;";
const ROW_PORT = "port: boundPort,";
const ROW_SUBJECT = "the start on ${tcpAddress(target.host, boundPort)}";
const ROW_CALL = "engine.auditServerStart(row);";
const RECORD_HEAD = /^ {2}(?:async\s+)?function\s+recordStart\s*\(/m;
const BIND_CALLBACK = "server.listen(target, () => {";
const BIND_RESOLVE = "      resolve();\n    });";

function withoutComments(text: string): string {
  return text.replace(/^\s*\/\*[\s\S]*?\*\//gm, "").replace(/^\s*\/\/.*$/gm, "");
}

function headsOf(text: string, name: string, indent = "  "): RegExpExecArray[] {
  return [...text.matchAll(new RegExp(`^${indent}(async\\s+)?function\\s+${name}\\s*\\(`, "gm"))];
}

/** A function from its head to its closing brace at its head's indent: two spaces for one nested in `createEgressProxy`. */
function bodyOf(text: string, name: string, indent = "  "): string {
  const head = headsOf(text, name, indent)[0];
  if (head === undefined) return "";
  const end = text.indexOf(`\n${indent}}\n`, head.index);
  return withoutComments(text.slice(head.index, end < 0 ? text.length : end));
}

function shapeOf(text: string): { heads: number[]; binds: number; recordsAfterBind: boolean } {
  const listener = bodyOf(text, "startListener");
  const bind = listener.indexOf(BIND);
  return {
    heads: [headsOf(text, "startListener").length, headsOf(text, "recordStart").length],
    binds: listener.split(BIND).length - 1,
    recordsAfterBind: bind >= 0 && listener.indexOf(ROW, bind) > bind,
  };
}

/** The lines that hold an `await`, from the end of `startListener`'s bind to the `catch` after its last `recordStart(`, the row's arguments included. */
function awaitsAfterBind(text: string): string[] {
  const listener = bodyOf(text, "startListener");
  const from = listener.indexOf(BIND) + BIND.length;
  const end = listener.indexOf(AFTER_ROW, listener.lastIndexOf(ROW));
  return listener
    .slice(from, end < from ? listener.length : end)
    .split("\n")
    .filter((line) => AWAIT.test(line))
    .map((line) => line.trim());
}

function awaitedRecords(text: string): number {
  return [...withoutComments(text).matchAll(/\bawait\s+recordStart\s*\(/g)].length;
}

function recordStartWaits(text: string): { async: boolean; awaits: boolean } {
  return {
    async: headsOf(text, "recordStart").some((head) => head[1] !== undefined),
    awaits: AWAIT.test(bodyOf(text, "recordStart")),
  };
}

/** How the bind helper `listen` settles: the deferring words in its body, and whether its own `resolve()`, no member's, stands inside `server.listen`'s callback, from `BIND_CALLBACK` to the `});` at that line's indent. */
function bindSettles(text: string): { defers: string[]; resolvesInListen: boolean } {
  const helper = bodyOf(text, "listen", "");
  const call = helper.indexOf(BIND_CALLBACK);
  const indent = call < 0 ? "" : (/[ \t]*$/.exec(helper.slice(0, call))?.[0] ?? "");
  const close = call < 0 ? -1 : helper.indexOf(`\n${indent}});`, call);
  return {
    defers: [...helper.matchAll(DEFERS)].map((match) => match[0]),
    resolvesInListen: close > call && OWN_RESOLVE.test(helper.slice(call, close)),
  };
}

/** A copy of the source with its one `from` replaced by `to`. */
function edited(from: string | RegExp, to: string): string {
  const found =
    typeof from === "string"
      ? SOURCE.split(from).length - 1
      : [...SOURCE.matchAll(new RegExp(from.source, "gm"))].length;
  if (found !== 1) throw new Error(`proxy.ts holds ${String(from)} ${String(found)} times`);
  return SOURCE.replace(from, () => to);
}

describe("the start order in proxy.ts", () => {
  it("startListener and recordStart have one head each, and startListener binds once and records after the bind", () => {
    expect(shapeOf(SOURCE)).toEqual({ heads: [1, 1], binds: 1, recordsAfterBind: true });
  });

  it("no await stands between startListener's bind and the catch after its last recordStart, the row's arguments included", () => {
    expect(awaitsAfterBind(SOURCE)).toEqual([]);
  });

  it("no recordStart is awaited", () => {
    expect(awaitedRecords(SOURCE)).toBe(0);
  });

  it("recordStart is no async function and holds no await", () => {
    expect(recordStartWaits(SOURCE)).toEqual({ async: false, awaits: false });
  });

  it("the bind helper listen resolves in server.listen's callback and defers nothing", () => {
    expect(bindSettles(SOURCE)).toEqual({ defers: [], resolvesInListen: true });
  });
});

describe("each check of the start order refuses an edit made in a copy of proxy.ts", () => {
  it("a recordStart that is no function declaration has no head", () => {
    expect(shapeOf(edited(RECORD_HEAD, "  const recordStart = (")).heads[1]).toBe(0);
  });

  it("an await planted between the bind and the TCP listener's row is found", () => {
    const text = edited(TCP_PORT, `await Promise.resolve("planted");\n      ${TCP_PORT}`);

    expect(awaitsAfterBind(text)).toContain('await Promise.resolve("planted");');
  });

  it("an await in the TCP listener's row's port is found", () => {
    const text = edited(ROW_PORT, "port: await Promise.resolve(boundPort),");

    expect(awaitsAfterBind(text)).toContain("port: await Promise.resolve(boundPort),");
  });

  it("an await in the TCP listener's row's subject template is found", () => {
    const text = edited(
      ROW_SUBJECT,
      "the start on ${await Promise.resolve(tcpAddress(target.host, boundPort))}",
    );

    expect(awaitsAfterBind(text)).toContainEqual(expect.stringContaining("the start on ${await "));
  });

  it("an awaited recordStart is counted", () => {
    const text = edited(TCP_PORT, `await recordStart(row, "planted");\n      ${TCP_PORT}`);

    expect(awaitedRecords(text)).toBe(awaitedRecords(SOURCE) + 1);
  });

  it("an async recordStart, and one that holds an await, are found", () => {
    const awaiting = edited(ROW_CALL, `await Promise.resolve();\n      ${ROW_CALL}`);

    expect(recordStartWaits(edited(RECORD_HEAD, "  async function recordStart(")).async).toBe(true);
    expect(recordStartWaits(awaiting).awaits).toBe(true);
  });

  it("a bind helper whose callback is put off through setImmediate is found", () => {
    const text = edited(BIND_CALLBACK, "server.listen(target, () => setImmediate(() => {");

    expect(bindSettles(text).defers).toContain("setImmediate");
  });

  it("a bind helper whose callback is put off through setInterval is found", () => {
    const text = edited(BIND_CALLBACK, "server.listen(target, () => setInterval(() => {");

    expect(bindSettles(text).defers).toContain("setInterval");
  });

  it("a bind helper that resolves after server.listen's callback, or through Promise.resolve, is found", () => {
    const after = edited(BIND_RESOLVE, "    });\n    resolve();");
    const promised = edited(BIND_RESOLVE, "      void Promise.resolve();\n    });");

    expect(bindSettles(after).resolvesInListen).toBe(false);
    expect(bindSettles(promised).resolvesInListen).toBe(false);
  });
});
