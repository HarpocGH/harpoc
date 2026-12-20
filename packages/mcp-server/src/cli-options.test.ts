import { execFileSync } from "node:child_process";
import { fstatSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_MCP_HTTP_PORT } from "./http.js";
import {
  MAX_LAUNCH_TOKEN_FILE_BYTES,
  parseAllowedHostsOption,
  parseAllowTokenlessOption,
  parseHttpPortOption,
  parseTokenFileOption,
  parseUrlOption,
  parseVaultDirOption,
  readLaunchTokenFile,
} from "./cli-options.js";
import type { TokenFileRead } from "./cli-options.js";
import { expectAbsent } from "@harpoc/test-utils";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, openSync: vi.fn(actual.openSync), fstatSync: vi.fn(actual.fstatSync) };
});

const URL_CREDENTIAL = "s3cret";
const MARKER = "zq-foreign-text-marker";

function refusalMessage(read: TokenFileRead): string {
  if (read.ok) throw new Error("the token file was read, not refused");
  return read.message;
}

describe("parseHttpPortOption", () => {
  it("defaults to DEFAULT_MCP_HTTP_PORT when --port is absent", () => {
    expect(parseHttpPortOption(undefined)).toEqual({
      ok: true,
      port: DEFAULT_MCP_HTTP_PORT,
    });
  });

  it.each(["1", "3001", "65535"])("accepts %j", (raw) => {
    expect(parseHttpPortOption(raw)).toEqual({ ok: true, port: Number(raw) });
  });

  // The message is byte-identical to the earlier `Number()` parser's, so a
  // launcher matching on it sees no change; only the accepted forms narrow.
  it.each(["0", "65536", "abc", "0x10", "1e2", " 5 ", "5.0", "+5", ""])(
    "refuses %j with the unchanged message",
    (raw) => {
      expect(parseHttpPortOption(raw)).toEqual({
        ok: false,
        message: `Error: Invalid port "${raw}". Must be 1-65535.\n`,
      });
    },
  );

  // Source-text tripwire: main() is not exported, and the integration test
  // `mcp-port-refusal.test.ts` spawns the built binary; this tripwire keeps
  // `index.ts` on the helper even when that dist is stale.
  it("index.ts routes --port through parseHttpPortOption and never coerces it", () => {
    const source = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(source).toContain("parseHttpPortOption(");
    // Rename-proof: index.ts has no numeric coercion at all — every numeric
    // flag routes through shared's isDecimalInteger via parseHttpPortOption.
    expect(source).not.toMatch(/\b(Number|parseInt|parseFloat)\(/);
  });
});

describe("readLaunchTokenFile", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-token-file-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("returns the trimmed content of a regular file", () => {
    const path = join(dir, "token");
    writeFileSync(path, "  a.b.c\n", "utf8");
    expect(readLaunchTokenFile(path)).toEqual({ ok: true, token: "a.b.c" });
  });

  it("refuses a missing file, naming the path and ENOENT, never node's sentence", () => {
    const path = join(dir, "missing");
    expect(readLaunchTokenFile(path)).toEqual({
      ok: false,
      message: `Error: Cannot read --token-file ${path} (ENOENT)\n`,
    });
  });

  it("a read that fails after the open names the path and the error's listed code, never its words", () => {
    const path = join(dir, "token");
    writeFileSync(path, "a.b.c\n", "utf8");
    vi.mocked(fstatSync).mockImplementationOnce(() => {
      throw Object.assign(new Error(MARKER), { code: "EIO" });
    });
    const message = refusalMessage(readLaunchTokenFile(path));
    expectAbsent(message, MARKER, "the refusal");
    expect(message).toBe(`Error: Cannot read --token-file ${path} (EIO)\n`);
  });

  it.each([
    { label: "no code", error: () => new Error(MARKER) },
    {
      label: "a code off the list",
      error: () => Object.assign(new Error(MARKER), { code: MARKER }),
    },
  ])("an open that fails with $label reads unknown error, never the error's words", ({ error }) => {
    const path = join(dir, "token");
    vi.mocked(openSync).mockImplementationOnce(() => {
      throw error();
    });
    const message = refusalMessage(readLaunchTokenFile(path));
    expectAbsent(message, MARKER, "the refusal");
    expect(message).toBe(`Error: Cannot read --token-file ${path} (unknown error)\n`);
  });

  it("refuses an empty or whitespace-only file", () => {
    const path = join(dir, "empty");
    writeFileSync(path, "\n \n", "utf8");
    expect(readLaunchTokenFile(path)).toEqual({
      ok: false,
      message: `Error: --token-file ${path} is empty.\n`,
    });
  });

  it("refuses a directory", () => {
    expect(readLaunchTokenFile(dir)).toEqual({
      ok: false,
      message: `Error: --token-file ${dir} is not a regular file.\n`,
    });
  });

  it("refuses a file over the 16 KiB cap without reading it", () => {
    const path = join(dir, "big");
    writeFileSync(path, "x".repeat(MAX_LAUNCH_TOKEN_FILE_BYTES + 1), "utf8");
    expect(readLaunchTokenFile(path)).toEqual({
      ok: false,
      message: `Error: --token-file ${path} exceeds the 16 KiB launch-token limit.\n`,
    });
  });

  // Source-text tripwire, like the --port one above: index.ts reads the
  // launch token through the helper and carries no argv value channel.
  it("index.ts reads the launch token through readLaunchTokenFile and never from an argv value", () => {
    const source = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(source).toContain("readLaunchTokenFile(");
    expect(source).not.toMatch(/launchToken:\s*\(?values\.token\b/);
  });

  // Source-text tripwire: the size cap and the bytes read must be the same
  // file, which only a single descriptor (open, fstat, bounded read)
  // guarantees — a path re-open (statSync + readFileSync) admits a swap
  // between the two calls.
  it("reads the file through one descriptor — fstat and a bounded read, never a path re-open", () => {
    const source = readFileSync(new URL("./cli-options.ts", import.meta.url), "utf8");
    expect(source).toContain("fstatSync(");
    expect(source).toContain("readSync(");
    expect(source).not.toMatch(/\breadFileSync\(|\bstatSync\(/);
  });

  it.skipIf(process.platform === "win32")(
    "refuses a FIFO without blocking, naming it as not a regular file",
    () => {
      const path = join(dir, "fifo");
      execFileSync("mkfifo", [path]);
      expect(readLaunchTokenFile(path)).toEqual({
        ok: false,
        message: `Error: --token-file ${path} is not a regular file.\n`,
      });
    },
  );
});

describe("parseTokenFileOption", () => {
  it("returns undefined when --token-file is absent", () => {
    expect(parseTokenFileOption(undefined)).toEqual({ ok: true, value: undefined });
  });

  it("accepts a path", () => {
    expect(parseTokenFileOption("/tmp/token")).toEqual({ ok: true, value: "/tmp/token" });
  });

  it.each([true, "", 42])("refuses a value-less or non-path %j", (raw) => {
    expect(parseTokenFileOption(raw)).toEqual({
      ok: false,
      message: "Error: --token-file requires a path.\n",
    });
  });

  it.each(["--allow-tokenless", "-"])(
    "refuses a flag-shaped value %j, the next flag parseArgs consumed as the path",
    (raw) => {
      expect(parseTokenFileOption(raw)).toEqual({
        ok: false,
        message: "Error: --token-file requires a path.\n",
      });
    },
  );

  it("accepts a dash-led path written as ./-name", () => {
    expect(parseTokenFileOption("./-weird")).toEqual({ ok: true, value: "./-weird" });
  });
});

describe("parseVaultDirOption", () => {
  it("returns undefined when --vault-dir is absent", () => {
    expect(parseVaultDirOption(undefined)).toEqual({ ok: true, value: undefined });
  });

  it("accepts a path", () => {
    expect(parseVaultDirOption("/tmp/vault")).toEqual({ ok: true, value: "/tmp/vault" });
  });

  it.each(["", "  ", true])("refuses an empty, blank or value-less --vault-dir %j", (raw) => {
    expect(parseVaultDirOption(raw)).toEqual({
      ok: false,
      message: "Error: --vault-dir requires a path.\n",
    });
  });

  it.each(["--http", "-x"])(
    "refuses a flag-shaped value %j, the next flag parseArgs consumed as the path",
    (raw) => {
      expect(parseVaultDirOption(raw)).toEqual({
        ok: false,
        message: "Error: --vault-dir requires a path.\n",
      });
    },
  );

  it("accepts a dash-led path written as ./-name", () => {
    expect(parseVaultDirOption("./-weird")).toEqual({ ok: true, value: "./-weird" });
  });

  it.each([
    ["a space", " x"],
    ["a tab", "\tx"],
    ["a no-break space", "\u00a0x"],
  ])("refuses a --vault-dir that begins with white space (%s)", (_, raw) => {
    expect(parseVaultDirOption(raw)).toEqual({
      ok: false,
      message:
        "Error: --vault-dir must not begin with white space; give such a directory by its absolute path.\n",
    });
  });

  it("accepts a --vault-dir that ends with white space as given", () => {
    expect(parseVaultDirOption("x ")).toEqual({ ok: true, value: "x " });
  });

  it("index.ts routes --vault-dir through parseVaultDirOption and never tests it for truthiness", () => {
    const source = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(source).toContain('parseVaultDirOption(values["vault-dir"])');
    expect(source).not.toContain('values["vault-dir"] as string');
    expect(source).not.toMatch(/if \(vaultDirOption\) return/);
  });
});

describe("parseUrlOption", () => {
  it("returns undefined when --url is absent", () => {
    expect(parseUrlOption(undefined)).toEqual({ ok: true, value: undefined });
  });

  it.each([
    "http://127.0.0.1:3000",
    "http://localhost:3000/",
    "http://[::1]:3000",
    "https://vault.example",
    "https://vault.example/harpoc/",
    "http://127.0.0.1:3000/?",
  ])("accepts %j", (raw) => {
    const parsed = parseUrlOption(raw);
    expect(parsed.ok).toBe(true);
    expect((parsed as { value: URL }).value.href).toBe(new URL(raw).href);
  });

  it.each([true, "", "  ", "--token-file", "-"])(
    "refuses a value-less, blank or flag-shaped --url %j",
    (raw) => {
      expect(parseUrlOption(raw)).toEqual({
        ok: false,
        message: "Error: --url requires a base URL.\n",
      });
    },
  );

  it.each(["127.0.0.1:3000", "vault", "http://"])("refuses %j as no absolute URL", (raw) => {
    expect(parseUrlOption(raw)).toEqual({
      ok: false,
      message: "Error: --url is not an absolute URL.\n",
    });
  });

  it.each(["ftp://127.0.0.1", "ws://127.0.0.1:3000", "file:///tmp/vault", "localhost:3000"])(
    "refuses the scheme of %j",
    (raw) => {
      expect(parseUrlOption(raw)).toEqual({
        ok: false,
        message: "Error: --url must use http: or https:.\n",
      });
    },
  );

  // The refusal names the defect, never the value: the value is the credential.
  it.each([
    ["a URL with a user and a password", "http://agent:s3cret@127.0.0.1:3000"],
    ["a URL with a user part alone", "https://s3cret@vault.example"],
  ])("refuses credentials in %s without echoing them", (_label, raw) => {
    const parsed = parseUrlOption(raw);
    expectAbsent(JSON.stringify(parsed), URL_CREDENTIAL);
    expect(parsed).toEqual({
      ok: false,
      message: "Error: --url must not carry credentials; pass the token with --token-file.\n",
    });
  });

  it.each([
    ["a URL whose query carries a token", "http://127.0.0.1:3000?token=s3cret"],
    ["a URL whose fragment carries a token", "http://127.0.0.1:3000/#s3cret"],
  ])("refuses the query or fragment of %s without echoing it", (_label, raw) => {
    const parsed = parseUrlOption(raw);
    expectAbsent(JSON.stringify(parsed), URL_CREDENTIAL);
    expect(parsed).toEqual({
      ok: false,
      message: "Error: --url must be a base URL, without a query or fragment.\n",
    });
  });

  it.each(["http://vault.example:3000", "http://10.0.0.5:3000", "http://0.0.0.0:3000"])(
    "refuses plain http: to the non-loopback %j",
    (raw) => {
      expect(parseUrlOption(raw)).toEqual({
        ok: false,
        message:
          "Error: --url over plain http: is accepted for a loopback host only; use https:.\n",
      });
    },
  );

  it("index.ts routes --url through parseUrlOption", () => {
    const source = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(source).toContain("parseUrlOption(values.url)");
    expect(source).not.toMatch(/new URL\(values\.url/);
  });

  // Source-text tripwire beside the spawned binary's resolve hook
  // (`index.spawn.test.ts`): the binary's static graph holds no engine module,
  // so `--url` runs without one even when that dist is stale.
  it("index.ts and cli-options.ts import no engine module statically", () => {
    const index = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(index).not.toMatch(/^import (?!type )[^;]*from "@harpoc\/core";$/m);
    expect(index).not.toMatch(/^import (?!type )[^;]*from "\.\/(server|http)\.js";$/m);
    expect(index).not.toMatch(/^export [^;]*from "/m);
    expect(index).toContain('import("@harpoc/core")');
    const options = readFileSync(new URL("./cli-options.ts", import.meta.url), "utf8");
    expect(options).not.toMatch(/from "\.\/(server|http)\.js";/);
  });
});

describe("parseAllowTokenlessOption", () => {
  it.each([undefined, false])("is false when --allow-tokenless is absent (%j)", (raw) => {
    expect(parseAllowTokenlessOption(raw)).toEqual({ ok: true, value: false });
  });

  it("accepts the bare flag", () => {
    expect(parseAllowTokenlessOption(true)).toEqual({ ok: true, value: true });
  });

  it.each(["no", "true", 1])("refuses a valued --allow-tokenless %j", (raw) => {
    expect(parseAllowTokenlessOption(raw)).toEqual({
      ok: false,
      message: "Error: --allow-tokenless takes no value.\n",
    });
  });
});

describe("parseAllowedHostsOption", () => {
  it("is empty when --allowed-host is absent", () => {
    expect(parseAllowedHostsOption(undefined)).toEqual({ ok: true, hosts: [] });
  });

  it("normalizes one or many entries", () => {
    expect(parseAllowedHostsOption("Vault.Example")).toEqual({
      ok: true,
      hosts: ["vault.example"],
    });
    expect(parseAllowedHostsOption(["a.example", "[::1]"])).toEqual({
      ok: true,
      hosts: ["a.example", "::1"],
    });
  });

  it.each(["vault.example:3000", "https://vault.example", "vault.example/x", "", "--port"])(
    "refuses %j before any vault is opened, naming the entry",
    (raw) => {
      expect(parseAllowedHostsOption(["ok.example", raw])).toEqual({
        ok: false,
        message: `Error: Invalid --allowed-host "${raw}": a host name or IP address, without scheme, path or port.\n`,
      });
    },
  );

  // Under `strict: false` a value-less `--allowed-host` parses as `true`, and
  // an option-like value is swallowed as the entry — both are refused by the
  // flag's own message, naming the offending value, never crashing.
  it("refuses a non-string entry, naming it in its String() form", () => {
    expect(parseAllowedHostsOption([true])).toEqual({
      ok: false,
      message: `Error: Invalid --allowed-host "true": a host name or IP address, without scheme, path or port.\n`,
    });
    expect(parseAllowedHostsOption(true)).toEqual({
      ok: false,
      message: `Error: Invalid --allowed-host "true": a host name or IP address, without scheme, path or port.\n`,
    });
  });
});

describe("index.ts lifecycle ordering", () => {
  const source = (): string => readFileSync(new URL("./index.ts", import.meta.url), "utf8");

  // The latch is the first act of main(): a stop that lands while argv is
  // parsed, the session loads or the transport comes up meets a handler, not
  // the signal's default disposition.
  it("installs the signal latch before parsing argv and loading the session", () => {
    const text = source();
    const latch = text.indexOf("installSignalLatch()");
    const argv = text.indexOf("parseArgs({");
    const load = text.indexOf("await engine.loadSession()");
    expect(latch).toBeGreaterThanOrEqual(0);
    expect(argv).toBeGreaterThan(latch);
    expect(load).toBeGreaterThan(latch);
    // Rename-proof: index.ts registers no signal listener of its own.
    expect(text).not.toMatch(/process\.on\("SIG(INT|TERM|BREAK)"/);
  });

  it("checks the latch once the session is loaded, before any transport starts", () => {
    const text = source();
    const check = text.indexOf("latch.pending()");
    const load = text.indexOf("await engine.loadSession()");
    const http = text.indexOf("await startMcpHttpServer(");
    expect(check).toBeGreaterThan(load);
    expect(check).toBeLessThan(http);
  });

  // The banner is the readiness signal a launcher keys on: a stop sent on
  // seeing it must find the handlers armed — the race the Linux CI leg caught
  // at 0100d3e; and arming after the transport start is what pairs a
  // start row written during the setup with its stop row.
  it("arms the latch after the transport is up and before writing the readiness banner", () => {
    const text = source();
    const serve = text.indexOf("serveStdio(factory");
    const arm = text.indexOf("latch.arm(");
    const banner = text.indexOf("process.stderr.write(banner)");
    expect(serve).toBeGreaterThanOrEqual(0);
    expect(arm).toBeGreaterThan(serve);
    expect(banner).toBeGreaterThan(arm);
  });

  // stdout is the stdio transport; a session-file or job-wrapper warning goes
  // where the banner goes.
  it("wires both warning seams to stderr and never writes to stdout", () => {
    const text = source();
    expect(text).toContain("onSessionFilePermissionRepairFailure");
    expect(text).toContain("onJobWrapperUnavailable");
    expect(text).toContain("the Windows job wrapper is unavailable");
    expect(text).not.toMatch(/console\.log\(/);
    expect(text).not.toMatch(/process\.stdout\.write\(/);
  });
});
