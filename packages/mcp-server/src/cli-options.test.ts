import { execFileSync } from "node:child_process";
import { fstatSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_MCP_HTTP_PORT } from "./http.js";
import {
  LAUNCH_OPTIONS,
  MAX_LAUNCH_TOKEN_FILE_BYTES,
  parseAllowedHostsOption,
  parseAllowTokenlessOption,
  parseHttpPortOption,
  parsePqKeyExchangeOption,
  parseTokenFileOption,
  parseUrlOption,
  parseVaultDirOption,
  readLaunchTokenFile,
  refuseUntakenArgument,
} from "./cli-options.js";
import type { OptionParse, TokenFileRead } from "./cli-options.js";
import { expectAbsent } from "@harpoc/test-utils";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, openSync: vi.fn(actual.openSync), fstatSync: vi.fn(actual.fstatSync) };
});

const URL_CREDENTIAL = "s3cret";
const MARKER = "zq-foreign-text-marker";
const MISPLACED_TOKEN = "misplaced.launch.token";

function refusalMessage(parsed: TokenFileRead | OptionParse<unknown>): string {
  if (parsed.ok) throw new Error("the value was taken, not refused");
  return parsed.message;
}

/** The one text on an argument `harpoc-mcp` does not take, which names it by its place alone. */
function untaken(place: number): string {
  return (
    `Error: argument ${String(place)} after the program's path is not one harpoc-mcp takes there. ` +
    "An option is given exactly as it is spelt, so a blank, a quote or an invisible character in the argument counts, and a value does not begin with a dash, nor with a blank or a quote and then a dash (give such a path as ./-name). " +
    "harpoc-mcp takes --vault-dir <path>, --token-file <path>, --allow-tokenless, --url <base>, --pq-key-exchange, --http and, beside --http only, --host <address>, --port <number> and --allowed-host <name>.\n"
  );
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
  // `main.ts` on the helper even when that dist is stale.
  it("main.ts routes --port through parseHttpPortOption and never coerces it", () => {
    const source = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
    expect(source).toContain("parseHttpPortOption(");
    // Rename-proof: main.ts has no numeric coercion at all — every numeric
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

  // Source-text tripwire, like the --port one above: main.ts reads the
  // launch token through the helper and carries no argv value channel.
  it("main.ts reads the launch token through readLaunchTokenFile and never from an argv value", () => {
    const source = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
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
      execFileSync("mkfifo", [path], { timeout: 5_000, killSignal: "SIGKILL" });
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

  it("main.ts routes --vault-dir through parseVaultDirOption and never tests it for truthiness", () => {
    const source = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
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

  it.each([true, "", "--token-file", "-"])(
    "refuses a value-less, empty or flag-shaped --url %j",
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

  it.each([
    ["a value of blanks alone", "  "],
    ["a blank ahead", " https://vault.example"],
    ["a line's end behind", "https://vault.example\n"],
    ["a tab inside the scheme", "ht\ttps://vault.example"],
    ["a blank in its path, an option behind it", "https://vault.example/ --pq-key-exchange"],
    ["a no-break space", "https://vault.example/\u00a0x"],
    ["a byte-order mark ahead", "\ufeffhttps://vault.example"],
    ["a NUL", "https://vault.example/\0"],
    ["a C1 control character", "https://vault.example/\u0085"],
    ["a blank beside credentials", "https://agent:s3cret@vault.example/ x"],
  ])("refuses a --url with %s, naming the option and nothing of the value", (_label, raw) => {
    const parsed = parseUrlOption(raw);
    expectAbsent(refusalMessage(parsed), URL_CREDENTIAL);
    expect(parsed).toEqual({
      ok: false,
      message: "Error: --url must not contain white space or a control character.\n",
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

  it("main.ts routes --url through parseUrlOption", () => {
    const source = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
    expect(source).toContain("parseUrlOption(values.url)");
    expect(source).not.toMatch(/new URL\(values\.url/);
  });

  // Source-text tripwire beside the spawned binary's resolve hook
  // (`index.spawn.test.ts`): the binary's static graph holds no engine module,
  // so `--url` runs without one even when that dist is stale.
  it("main.ts and cli-options.ts import no engine module statically", () => {
    const main = readFileSync(new URL("./main.ts", import.meta.url), "utf8");
    expect(main).not.toMatch(/^import (?!type )[^;]*from "@harpoc\/core";$/m);
    expect(main).not.toMatch(/^import (?!type )[^;]*from "\.\/(server|http)\.js";$/m);
    expect(main).not.toMatch(/^export [^;]*from "/m);
    expect(main).toContain('import("@harpoc/core")');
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

describe("refuseUntakenArgument", () => {
  function refused(args: string[]): string | undefined {
    const { tokens } = parseArgs({ args, options: LAUNCH_OPTIONS, strict: false, tokens: true });
    return refuseUntakenArgument(tokens);
  }

  it.each([
    { args: ["--vault-dir", "/v"] },
    { args: ["--vault-dir=/v", "--token-file=/t"] },
    { args: ["--vault-dir", "./-weird"] },
    { args: ["--vault-dir", "./ '-weird'"] },
    { args: ["--token-file", " 'a-b'"] },
    { args: ["--allow-tokenless"] },
    { args: ["--url", "http://127.0.0.1:3000", "--token-file", "/t"] },
    { args: ["--url", "https://vault.example", "--token-file", "/t", "--pq-key-exchange"] },
    { args: ["--http", "--port", "3001"] },
    { args: ["--port", "3001", "--http"] },
    { args: ["--http", "--host", "10.0.0.5", "--allowed-host", "a.example", "--allowed-host=b"] },
  ])("takes $args", ({ args }) => {
    expect(refused(args)).toBeUndefined();
  });

  it.each([
    { label: "a positional", args: ["start"], place: 1 },
    { label: "a positional behind an option and its value", args: ["--url", "u", "x"], place: 3 },
    { label: "an empty argument", args: [""], place: 1 },
    { label: "a dash alone", args: ["-"], place: 1 },
    { label: "a --", args: ["--"], place: 1 },
    { label: "a -- behind an option", args: ["--http", "--"], place: 2 },
    { label: "a -- ahead of an option", args: ["--", "--http"], place: 1 },
    { label: "the first of two", args: ["--http", "--one", "--two"], place: 2 },
    { label: "a string option without a value", args: ["--vault-dir"], place: 1 },
    { label: "--port without a value", args: ["--http", "--port"], place: 2 },
    { label: "a flag as a value", args: ["--vault-dir", "--http"], place: 2 },
    { label: "a flag as a value by =", args: ["--vault-dir=--http"], place: 1 },
    { label: "a dash as a value", args: ["--token-file", "-"], place: 2 },
    { label: "a dash-led --url", args: ["--url", "--token-file", "/t"], place: 2 },
    { label: "a dash-led --port", args: ["--http", "--port", "-1"], place: 3 },
    { label: "a dash-led --allowed-host", args: ["--http", "--allowed-host=-a"], place: 2 },
    { label: "a typographic dash", args: ["--vault-dir", "\u2013\u2013http"], place: 2 },
    { label: "a typographic dash by =", args: ["--token-file=\u2014x"], place: 1 },
    { label: "--http with a value", args: ["--http=true"], place: 1 },
    { label: "--allow-tokenless with an empty value", args: ["--allow-tokenless="], place: 1 },
    { label: "--pq-key-exchange with a value", args: ["--pq-key-exchange=false"], place: 1 },
    { label: "--host without --http", args: ["--host", "h"], place: 1 },
    { label: "--host by = without --http", args: ["--host=h"], place: 1 },
    { label: "--port without --http", args: ["--vault-dir", "/v", "--port", "1"], place: 3 },
    { label: "--port that takes --http as its value", args: ["--port", "--http"], place: 1 },
  ])("refuses $label by its place, $place", ({ args, place }) => {
    expect(refused(args)).toBe(untaken(place));
  });

  it.each(
    Object.entries(LAUNCH_OPTIONS)
      .filter(([name, { type }]) => type === "string" && name !== "token")
      .map(([name]) => name),
  )("refuses a --%s whose value has a dash behind blanks and quotes, apart and by =", (name) => {
    for (const value of [
      " -x",
      "\t--http",
      "\ufeff-x",
      "'-x'",
      '"--http"',
      "'\u2013x",
      " ' \"-x",
    ]) {
      expect(refused(["--http", `--${name}`, value])).toBe(untaken(3));
      expect(refused(["--http", `--${name}=${value}`])).toBe(untaken(2));
    }
  });

  it.each([
    "--valut-dir",
    "--valut-dir=/v",
    "--vault_dir",
    "--Vault-Dir",
    "-vault-dir",
    "---vault-dir",
    "\u2013\u2013vault-dir",
    "--vault-dir ",
    "--vault-dir\u200b",
    "--no-http",
    "--no-allow-tokenless",
    "--help",
    "-h",
    "--=x",
    "--__proto__",
    "--__proto__=x",
    "--constructor",
    "--constructor=x",
  ])("refuses %j, which is no option of it", (typed) => {
    expect(refused([typed])).toBe(untaken(1));
    expect(refused(["--http", typed])).toBe(untaken(2));
  });

  it("names no part of an argument, a token that stands where none is taken among them", () => {
    for (const args of [
      [MISPLACED_TOKEN],
      ["--tokn", MISPLACED_TOKEN],
      [`--tokn=${MISPLACED_TOKEN}`],
      [`-${MISPLACED_TOKEN}`],
      [`--${MISPLACED_TOKEN}`],
      ["--", MISPLACED_TOKEN],
      [`--http=${MISPLACED_TOKEN}`],
      [`--token-file=-${MISPLACED_TOKEN}`],
      ["--host", MISPLACED_TOKEN],
    ]) {
      const message = refused(args);
      expectAbsent(message, MISPLACED_TOKEN, "the refusal");
      expect(message).toBe(untaken(1));
    }
  });

  it("lists every option but --token, which is refused in words of its own", () => {
    const list = untaken(1).split("harpoc-mcp takes ").at(-1) as string;
    const listed = new Set([...list.matchAll(/--([a-z-]+)/g)].map(([, name]) => name));
    expect(refused(["x"])).toBe(untaken(1));
    expect([...listed].sort()).toEqual(
      Object.keys(LAUNCH_OPTIONS)
        .filter((name) => name !== "token")
        .sort(),
    );
  });
});

describe("parsePqKeyExchangeOption", () => {
  const url = new URL("https://vault.example");

  /** What `main()` makes of an argument list: the refusal of one it does not take, else the flag's judgement. */
  function judged(args: string[], given: URL | undefined): OptionParse<boolean> {
    const { values, tokens } = parseArgs({
      args,
      options: LAUNCH_OPTIONS,
      strict: false,
      tokens: true,
    });
    const refusal = refuseUntakenArgument(tokens);
    if (refusal !== undefined) return { ok: false, message: refusal };
    return parsePqKeyExchangeOption(values["pq-key-exchange"], given);
  }

  it("is false when --pq-key-exchange is absent, with --url and without", () => {
    expect(judged([], url)).toEqual({ ok: true, value: false });
    expect(judged([], undefined)).toEqual({ ok: true, value: false });
    expect(parsePqKeyExchangeOption(false, url)).toEqual({ ok: true, value: false });
  });

  it.each([
    { args: ["--url", "https://vault.example", "--pq-key-exchange"] },
    { args: ["--pq-key-exchange", "--url", "https://vault.example"] },
    { args: ["--pq-key-exchange", "--pq-key-exchange"] },
  ])("accepts the bare flag, once or twice, ahead of --url or behind it: $args", ({ args }) => {
    expect(judged(args, url)).toEqual({ ok: true, value: true });
  });

  it.each([
    { args: ["--pq-key-exchange", "-no-color", "--verbose"], place: 2 },
    { args: ["-v", "-abc", "--pq-key-exchange"], place: 1 },
    { args: ["--host", "h", "--pq-key-exchange", "--", "--pq-keyexchange"], place: 1 },
    { args: ["--host", "--", "--pq-key-exchange"], place: 1 },
  ])(
    "refuses an argument the program does not take beside the flag, which node reads: $args",
    ({ args, place }) => {
      expect(judged(args, url)).toEqual({ ok: false, message: untaken(place) });
    },
  );

  it.each([
    { args: ["-no-color", "--pq-key-exchange"], place: 1 },
    { args: ["-allowed-host", "x", "--pq-key-exchange"], place: 1 },
    { args: ["-no-color", "--pq-key-exchange", "--", "x"], place: 1 },
    { args: ["-no-color", "--pq-key-exchange=x"], place: 1 },
    { args: ["--host", "--pq-key-exchange"], place: 1 },
    { args: ["--port", "--pq-key-exchange"], place: 1 },
    { args: ["--allowed-host", "--pq-key-exchange"], place: 2 },
    { args: ["--token-file", "--pq-key-exchange"], place: 2 },
    { args: ["--pq-key-exchange", "--host", "--pq-key-exchange"], place: 2 },
  ])(
    "refuses the flag, spelt as it is, where node does not read it as an option, with --url and without: $args",
    ({ args, place }) => {
      for (const given of [url, undefined]) {
        expect(judged(args, given)).toEqual({ ok: false, message: untaken(place) });
      }
    },
  );

  it.each([
    "--pq",
    "--pq=x",
    "--pq-keyexchange",
    "--pq-key-exchang",
    "--pq-key-exchanges",
    "--pq_key_exchange",
    "--pqKeyExchange",
    "--PQ-key-exchange",
    "--Pq-Key-Exchange",
    "-pq-key-exchange",
    "-PQ-KEY-EXCHANGE",
    "-pq",
    "---pq-key-exchange",
    "----PQ",
    "\u2010pq-key-exchange",
    "\u2011pq-key-exchange",
    "\u2013pq-key-exchange",
    "\u2014pq-key-exchange",
    "\u2212\u2212pq-key-exchange",
    "\uff0d\uff0dpq-key-exchange",
    "-\u2013PQ-key-exchange",
  ])(
    "refuses %s, an option it does not know that begins with --pq, alone, beside the flag, ahead of other options, as another's value and behind one that ends node's options",
    (typed) => {
      for (const { args, place } of [
        { args: [typed], place: 1 },
        { args: ["--pq-key-exchange", typed], place: 2 },
        { args: [typed, "--url", "https://vault.example"], place: 1 },
        { args: ["--token-file", typed], place: 2 },
        { args: ["--http", "--host", typed], place: 3 },
        { args: ["-no-color", typed], place: 1 },
        { args: ["--host", "--", typed], place: 1 },
      ]) {
        expect(judged(args, url)).toEqual({ ok: false, message: untaken(place) });
      }
    },
  );

  it.each([
    ["a blank ahead", " --pq-key-exchange"],
    ["a tab ahead", "\t--pq-key-exchange"],
    ["a line's end ahead", "\r\n--pq-key-exchange"],
    ["a no-break space ahead", "\u00a0--pq-key-exchange"],
    ["a byte-order mark ahead", "\ufeff--pq-key-exchange"],
    ["a byte-order mark and blanks ahead", "\ufeff  --pq-key-exchange"],
    ["a blank behind", "--pq-key-exchange "],
    ["a byte-order mark behind", "--pq-key-exchange\ufeff"],
    ["blanks on both sides", " --pq-key-exchange "],
    ["single quotes", "'--pq-key-exchange'"],
    ["double quotes", '"--pq-key-exchange"'],
    ["quotes behind a byte-order mark", "\ufeff'--pq-key-exchange'"],
    ["quotes between blanks", ' "--pq-key-exchange" '],
    ["blanks inside quotes", "' --pq-key-exchange '"],
    ["a blank ahead and a value", " --pq-key-exchange=x"],
    ["quotes and a value", '"--pq-key-exchange=x"'],
    ["two pairs of quotes", "''--pq-key-exchange''"],
    ["one quote ahead", "'--pq-key-exchange"],
    ["a word joiner behind", "--pq-key-exchange\u2060"],
  ])(
    "refuses the flag with %s, which node does not read as the option, by itself and as the value of another, with --url and without",
    (_label, typed) => {
      for (const { args, place } of [
        { args: [typed], place: 1 },
        { args: ["--pq-key-exchange", typed], place: 2 },
        { args: [typed, "--url", "https://vault.example"], place: 1 },
        { args: ["--url", "https://vault.example", typed], place: 3 },
        { args: ["--token-file", typed], place: 2 },
        { args: ["--vault-dir", typed], place: 2 },
        { args: ["--http", "--host", typed], place: 3 },
        { args: ["-no-color", typed], place: 1 },
        { args: ["--host", "--", typed], place: 1 },
      ]) {
        for (const given of [url, undefined]) {
          expect(judged(args, given)).toEqual({ ok: false, message: untaken(place) });
        }
      }
    },
  );

  it.each([
    " --pq-keyexchange",
    "\t-pq-key-exchange",
    "\ufeff--PQ-key-exchange",
    "'--pq'",
    '"---pq-key-exchange"',
    ' "\u2013pq-key-exchange"',
    "\ufeff\u2014pq-key-exchange ",
  ])(
    "refuses %j, an option it does not know that begins with --pq once its blanks and quotes are set aside, by itself and as the value of another",
    (typed) => {
      for (const { args, place } of [
        { args: [typed], place: 1 },
        { args: ["--pq-key-exchange", typed], place: 2 },
        { args: ["--token-file", typed], place: 2 },
        { args: ["--vault-dir", typed], place: 2 },
        { args: ["--http", "--host", typed], place: 3 },
      ]) {
        for (const given of [url, undefined]) {
          expect(judged(args, given)).toEqual({ ok: false, message: untaken(place) });
        }
      }
    },
  );

  it.each([
    ["typographic quotes", "\u201c--pq-key-exchange\u201d"],
    ["a zero-width space ahead", "\u200b--pq-key-exchange"],
  ])(
    "refuses the flag with %s by itself; as the value of another option it stays that value",
    (_label, typed) => {
      expect(judged([typed], url)).toEqual({ ok: false, message: untaken(1) });
      for (const option of ["--token-file", "--vault-dir"]) {
        expect(judged([option, typed], url)).toEqual({ ok: true, value: false });
      }
    },
  );

  it.each([
    { args: ["x --pq-key-exchange"] },
    { args: [" --host=--pq-key-exchange "] },
    { args: ["'--host' --pq-key-exchange"] },
    { args: ["--host='--pq-key-exchange'"] },
    { args: ["' pq-key-exchange'"] },
    { args: ["--", " --pq-key-exchange"] },
    { args: ["--", "\ufeff--pq-key-exchange"] },
    { args: ["--", '"--pq-key-exchange"'] },
  ])(
    "refuses the flag, blanks and quotes around it or not, in the middle of another argument or behind --: $args",
    ({ args }) => {
      expect(judged(args, url)).toEqual({ ok: false, message: untaken(1) });
    },
  );

  it.each(["--no-pq-key-exchange", "--key-exchange", "-p", "-v", "--verbose=pq"])(
    "refuses %s, an option it does not know, by its place",
    (typed) => {
      expect(judged([typed], url)).toEqual({ ok: false, message: untaken(1) });
      expect(judged(["--pq-key-exchange", typed], url)).toEqual({ ok: false, message: untaken(2) });
    },
  );

  it.each([
    { args: ["pq-key-exchange"] },
    { args: ["--host", "pq-key-exchange"] },
    { args: ["--host=--pq-key-exchange"] },
    { args: ["--", "--pq-keyexchange"] },
    { args: ["--", "--pq-key-exchange"] },
    { args: ["-no-color", "--", "--pq-key-exchange"] },
  ])("refuses the flag without dashes, inside another argument or behind --: $args", ({ args }) => {
    expect(judged(args, url)).toEqual({ ok: false, message: untaken(1) });
  });

  it("refuses the bare flag without --url, where nothing would take the requirement", () => {
    expect(judged(["--pq-key-exchange"], undefined)).toEqual({
      ok: false,
      message:
        "Error: --pq-key-exchange requires --url <base>. It governs the bridge's connection to that REST server and nothing else.\n",
    });
  });

  it("refuses the bare flag beside an http: --url, whose connection has no key exchange", () => {
    expect(judged(["--pq-key-exchange"], new URL("http://127.0.0.1:3000"))).toEqual({
      ok: false,
      message:
        "Error: --pq-key-exchange requires an https: --url. A connection over plain http: has no key exchange.\n",
    });
  });

  it.each(["x", "false", ""])(
    "refuses a valued --pq-key-exchange %j, with --url and without",
    (value) => {
      for (const given of [url, new URL("http://127.0.0.1:3000"), undefined]) {
        expect(parsePqKeyExchangeOption(value, given)).toEqual({
          ok: false,
          message: "Error: --pq-key-exchange takes no value.\n",
        });
      }
    },
  );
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

describe("main.ts lifecycle ordering", () => {
  const source = (): string => readFileSync(new URL("./main.ts", import.meta.url), "utf8");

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
    // Rename-proof: main.ts registers no signal listener of its own.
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
