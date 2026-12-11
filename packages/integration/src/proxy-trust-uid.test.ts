import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AuditEventType, ErrorCode, PROXY_UNTRUSTED_UID_REPORT_MS } from "@harpoc/shared";
import { assertTierAvailable } from "./helpers/platform-tiers.js";
import {
  CLI_ENTRY,
  RAW_GET_TIMEOUT_MS,
  runAs,
  runCliAs,
  runNode,
  startCliServerOnFreePort,
  type CliServer,
} from "./helpers/spawn-cli.js";

/**
 * A CONNECT admitted by the peer's uid on the built CLI (design § 5.1.1): the daemon runs as the
 * vault user with the Harpoc CA for one name and `--proxy-trust-uid` for the agent user's uid. A
 * CONNECT to that name without `Proxy-Authorization` from a client started as the agent user is
 * served; the same from the suite's own account, and a plain request without the header from the
 * agent, get a missing credential's 407 — the account's first such CONNECT of a minute named in
 * the daemon's standard error with its uid. The CONNECT names a host among the CA's names, so its
 * 200 contacts no upstream and resolves no name; the agent's CONNECT to a name outside them is
 * refused before any TLS, its row and its line naming the way it came in.
 *
 * Linux only: /proc/net/tcp and `sudo -n -u`, the accounts of the `two-uid` tier
 * (HARPOC_TWO_UID_VAULT_USER, HARPOC_TWO_UID_AGENT_USER); where that tier is required, a missing
 * user or a refused sudo fails instead of skipping. The vault directory is a `mktemp -d` of the
 * vault user's, removed through sudo.
 */

const VAULT_USER = process.env["HARPOC_TWO_UID_VAULT_USER"];
const AGENT_USER = process.env["HARPOC_TWO_UID_AGENT_USER"];
const PASSWORD = "trust-uid-master-pw-1";
const AGENT = "agent-u";
const CA_NAME = "trust-uid.harpoc.test";
// Two names outside the CA's: a host refused again in the agent's window prints no second line.
const OUTSIDE_NAME = "outside.harpoc.test";
const MARKER_NAME = "marker.harpoc.test";
const ARGON2_TIMEOUT_MS = 110_000;
const PROXY_READY = new RegExp(
  `\\[harpoc\\] egress proxy listening on http://127\\.0\\.0\\.1:\\d+.* and 1 trusted uid \\(${AGENT}\\) — CONNECT for 1 host\\(s\\)`,
);

/** The daemon's line for the CONNECT to `name` refused 403, whatever follows its target. */
function deniedLine(name: string): RegExp {
  return new RegExp(
    `^\\[harpoc\\] egress proxy: PROXY_CONNECT_DENIED CONNECT ${name.replaceAll(".", "\\.")}:443 `,
    "m",
  );
}

/** The lines of the daemon's standard error written from `from` on that begin with `prefix`. */
function linesSince(server: CliServer, from: number, prefix: string): string[] {
  return server
    .stderrSoFar()
    .slice(from)
    .split(/\r?\n/)
    .filter((line) => line.startsWith(prefix));
}

/**
 * One request head on a raw socket to the proxy, under its own deadline: argv is the port, the
 * method, the request target, the Host, the deadline in ms and `line` or `end` — under `line` the
 * answer's status line is printed, under `end` the whole answer once the proxy ends the connection.
 */
const ANSWER_CLIENT = [
  "const [port, method, target, host, deadline, until] = process.argv.slice(1);",
  "const socket = require('node:net').connect(Number(port), '127.0.0.1');",
  "let answer = Buffer.alloc(0);",
  "const timer = setTimeout(() => socket.destroy(new Error('no answer in ' + deadline + ' ms')), Number(deadline));",
  "socket.on('connect', () => socket.write([method + ' ' + target + ' HTTP/1.1', 'Host: ' + host, '', ''].join('\\r\\n')));",
  "socket.on('data', (chunk) => {",
  "  answer = Buffer.concat([answer, chunk]);",
  "  const end = answer.indexOf('\\r\\n');",
  "  if (end < 0 || until === 'end') return;",
  "  clearTimeout(timer);",
  "  process.stdout.write(answer.subarray(0, end).toString('latin1'));",
  "  socket.destroy();",
  "});",
  "socket.on('end', () => { if (until !== 'end') return; clearTimeout(timer); process.stdout.write(answer.toString('latin1')); });",
  "socket.on('error', (err) => { clearTimeout(timer); process.stderr.write(String(err)); process.exitCode = 1; });",
  "socket.on('close', () => { clearTimeout(timer); if (answer.indexOf('\\r\\n') < 0) process.exitCode = 1; });",
].join("\n");

interface AuditRow {
  event_type: string;
  principal_id: string | null;
  success: boolean;
  detail: Record<string, unknown> | null;
}

describe.skipIf(process.platform !== "linux")(
  "a CONNECT admitted by the peer's uid on the built CLI (Linux only: two accounts through sudo -n -u)",
  () => {
    let available = false;
    let vault = "";
    let agent = "";
    let agentUid = 0;
    let vaultUid = 0;
    let vaultDir: string | undefined;
    let daemon: CliServer | undefined;
    let proxyPort = 0;

    const asVault = (args: string[], opts: { stdin?: string; timeoutMs?: number } = {}) =>
      runCliAs(vault, args, { vaultDir: vaultDir as string, ...opts });

    /** What a request head without `Proxy-Authorization` is answered with, sent as `user` (the suite's own account where none): its status line, or the whole answer up to the proxy's end. */
    async function answerOf(
      user: string | undefined,
      method: string,
      target: string,
      host: string,
      until: "line" | "end",
    ): Promise<string> {
      const argv = [
        "-e",
        ANSWER_CLIENT,
        String(proxyPort),
        method,
        target,
        host,
        String(RAW_GET_TIMEOUT_MS),
        until,
      ];
      const run =
        user === undefined ? await runNode(argv) : await runAs(user, [process.execPath, ...argv]);
      expect(run.code, run.stderr).toBe(0);
      return run.stdout;
    }

    /** The status a request head without `Proxy-Authorization` is answered with. */
    async function statusAs(
      user: string | undefined,
      method: string,
      target: string,
      host: string,
    ): Promise<number> {
      return Number((await answerOf(user, method, target, host, "line")).split(" ")[1]);
    }

    /** The status of a refusal and the code its JSON body names. */
    async function refusalAs(
      user: string | undefined,
      method: string,
      target: string,
      host: string,
    ): Promise<{ status: number; error: unknown }> {
      const answer = await answerOf(user, method, target, host, "end");
      expect(answer).toContain("\r\n\r\n");
      return {
        status: Number(answer.split(" ")[1]),
        error: (JSON.parse(answer.slice(answer.indexOf("\r\n\r\n") + 4)) as { error?: unknown })
          .error,
      };
    }

    beforeAll(async () => {
      let probeError: unknown;
      try {
        if (VAULT_USER === undefined || AGENT_USER === undefined) {
          throw new Error("HARPOC_TWO_UID_VAULT_USER and HARPOC_TWO_UID_AGENT_USER are not set");
        }
        for (const user of [VAULT_USER, AGENT_USER]) {
          const probe = await runAs(user, [process.execPath, CLI_ENTRY, "--version"]);
          if (probe.code !== 0) {
            throw new Error(`sudo -n -u ${user} cannot run the built CLI: ${probe.stderr.trim()}`);
          }
        }
        available = true;
      } catch (err) {
        probeError = err;
      }
      assertTierAvailable("two-uid", available, probeError);
      if (!available) return;
      vault = VAULT_USER as string;
      agent = AGENT_USER as string;
      const uidOf = async (user: string): Promise<number> => {
        const id = await runAs(user, ["id", "-u"]);
        expect(id.code, id.stderr).toBe(0);
        return Number(id.stdout.trim());
      };
      agentUid = await uidOf(agent);
      vaultUid = await uidOf(vault);

      const made = await runAs(vault, ["mktemp", "-d", join(tmpdir(), "harpoc-trust-uid-XXXXXX")]);
      expect(made.code, made.stderr).toBe(0);
      vaultDir = made.stdout.trim();

      // init leaves the vault unlocked with a session file, which the daemon loads.
      const init = await asVault(["init"], {
        stdin: `${PASSWORD}\n${PASSWORD}\n`,
        timeoutMs: ARGON2_TIMEOUT_MS,
      });
      expect(init.code, init.stderr).toBe(0);
      for (const args of [
        ["agent", "register", AGENT],
        ["proxy", "ca", "init", "--name-constraints", CA_NAME],
      ]) {
        const run = await asVault(args);
        expect(run.code, `${args.join(" ")}: ${run.stderr}`).toBe(0);
      }

      const started = await startCliServerOnFreePort(
        (port) => [
          "server",
          "start",
          "--session",
          "memory",
          "--proxy",
          "--proxy-port",
          String(port),
          "--proxy-trust-uid",
          `agent=${AGENT},uid=${String(agentUid)},secrets=api-key`,
        ],
        {
          vaultDir,
          user: vault,
          ready: (server) => server.waitForStderr(PROXY_READY),
        },
      );
      daemon = started.server;
      proxyPort = started.port;
    }, 180_000);

    afterAll(async () => {
      if (!available || vaultDir === undefined) return;
      try {
        await daemon?.stop();
      } finally {
        const leftover = await runAs(vault, ["pkill", "-KILL", "-u", vault, "-f", vaultDir]);
        const removed = await runAs(vault, ["rm", "-rf", "--", vaultDir]);
        expect(leftover.code, "a process of the vault user outlived the suite").toBe(1);
        expect(removed.code, removed.stderr).toBe(0);
      }
    });

    it("a CONNECT to the CA's name without Proxy-Authorization, from a client started as the agent user, is 200", async (ctx) => {
      if (!available) return ctx.skip();
      expect(await statusAs(agent, "CONNECT", `${CA_NAME}:443`, `${CA_NAME}:443`)).toBe(200);
    }, 60_000);

    it("the same CONNECT from the suite's own account, whose uid no spec names, is 407, and so is one more inside its minute; the daemon's standard error names that uid and the target once", async (ctx) => {
      if (!available) return ctx.skip();
      const server = daemon as CliServer;
      const from = server.stderrSoFar().length;
      const own = (process.getuid as () => number)();
      expect(new Set([own, agentUid, vaultUid]).size).toBe(3);
      const started = performance.now();
      expect(await statusAs(undefined, "CONNECT", `${CA_NAME}:443`, `${CA_NAME}:443`)).toBe(407);
      expect(await statusAs(undefined, "CONNECT", `${CA_NAME}:443`, `${CA_NAME}:443`)).toBe(407);
      expect(performance.now() - started).toBeLessThan(PROXY_UNTRUSTED_UID_REPORT_MS);
      // Its line follows any line of the two 407s on the same stream: once it is read, so are they.
      expect(await statusAs(agent, "CONNECT", `${MARKER_NAME}:443`, `${MARKER_NAME}:443`)).toBe(
        403,
      );
      await server.waitForStderr(deniedLine(MARKER_NAME));
      expect(linesSince(server, from, "[harpoc] egress proxy: INVALID_TOKEN CONNECT ")).toEqual([
        `[harpoc] egress proxy: INVALID_TOKEN CONNECT ${CA_NAME}:443 uid=${String(own)}`,
      ]);
    }, 60_000);

    it("a CONNECT from the agent user to a name outside the CA's names is 403 PROXY_CONNECT_DENIED: one access.denied row with tokenless: true and trusted_by: \"uid\", and the daemon's line ends tokenless=uid", async (ctx) => {
      if (!available) return ctx.skip();
      const server = daemon as CliServer;
      const from = server.stderrSoFar().length;
      const operation = `CONNECT ${OUTSIDE_NAME}:443`;
      expect(
        await refusalAs(agent, "CONNECT", `${OUTSIDE_NAME}:443`, `${OUTSIDE_NAME}:443`),
      ).toEqual({ status: 403, error: ErrorCode.PROXY_CONNECT_DENIED });
      await server.waitForStderr(deniedLine(OUTSIDE_NAME));
      const lines = linesSince(server, from, "[harpoc] egress proxy: PROXY_CONNECT_DENIED ");
      const audit = await asVault([
        "audit",
        "--event",
        AuditEventType.ACCESS_DENIED,
        "--limit",
        "500",
        "--json",
      ]);
      expect(audit.code, audit.stderr).toBe(0);
      const rows = (JSON.parse(audit.stdout) as AuditRow[]).filter(
        (row) => row.detail?.["operation"] === operation,
      );
      expect({
        lines,
        rows: rows.map((row) => [row.success, row.principal_id, row.detail]),
      }).toEqual({
        lines: [
          `[harpoc] egress proxy: PROXY_CONNECT_DENIED ${operation} principal=${AGENT} reason=ca tokenless=uid`,
        ],
        rows: [
          [
            false,
            AGENT,
            {
              operation,
              error: ErrorCode.PROXY_CONNECT_DENIED,
              reason: "proxy",
              interface: "proxy",
              tokenless: true,
              trusted_by: "uid",
            },
          ],
        ],
      });
    }, 60_000);

    it("a plain request without Proxy-Authorization from the agent user is 407: only a CONNECT is admitted by uid", async (ctx) => {
      if (!available) return ctx.skip();
      expect(await statusAs(agent, "GET", "http://127.0.0.1:9/", "127.0.0.1:9")).toBe(407);
    }, 60_000);

    it("the trusted uid's server.start row names the consumer, the uid and the TCP listener", async (ctx) => {
      if (!available) return ctx.skip();
      const audit = await asVault([
        "audit",
        "--event",
        AuditEventType.SERVER_START,
        "--limit",
        "500",
        "--json",
      ]);
      expect(audit.code, audit.stderr).toBe(0);
      const rows = (JSON.parse(audit.stdout) as AuditRow[]).filter(
        (row) => row.detail?.["uid"] !== undefined,
      );
      expect(rows.map((row) => row.detail)).toEqual([
        {
          transport: "proxy",
          tokenless: true,
          tty_prompt: false,
          consumer: AGENT,
          uid: agentUid,
          port: proxyPort,
          host: "127.0.0.1",
        },
      ]);
    }, 60_000);
  },
);
