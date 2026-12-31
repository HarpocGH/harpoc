import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runNode } from "./helpers/spawn-cli.js";
import { expectAbsent, TOKENLESS_WARNING } from "@harpoc/test-utils";

const MCP_ENTRY = join(
  dirname(createRequire(import.meta.url).resolve("@harpoc/mcp-server/package.json")),
  "dist",
  "index.js",
);
const REMOVED_FLAG_TOKEN = "not.a.jwt";

let vaultDir: string;

beforeAll(() => {
  vaultDir = mkdtempSync(join(tmpdir(), "harpoc-mcp-refusal-"));
});

afterAll(() => {
  rmSync(vaultDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function runMcp(args: string[]): Promise<{ code: number | null; stderr: string }> {
  return runNode([MCP_ENTRY, "--vault-dir", vaultDir, ...args]);
}

describe("harpoc-mcp --http --port (spawned binary)", () => {
  it("refuses a non-decimal port before touching any vault", async () => {
    const result = await runMcp(["--http", "--port", "0x10"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('Invalid port "0x10". Must be 1-65535.');
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);
});

describe("harpoc-mcp --token-file and the removed --token (spawned binary)", () => {
  it("refuses an unreadable token file before touching any vault", async () => {
    const missing = join(tmpdir(), `harpoc-no-such-token-${String(process.pid)}`);
    const result = await runMcp(["--token-file", missing]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain(`Cannot read --token-file ${missing}`);
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);

  it("refuses a value-less --token-file before touching any vault", async () => {
    const result = await runMcp(["--token-file"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain(
      "argument 3 after the program's path is not one harpoc-mcp takes",
    );
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);

  it("refuses the removed --token flag, never echoing its value", async () => {
    const result = await runMcp(["--token", REMOVED_FLAG_TOKEN]);
    expect(result.code).toBe(1);
    expectAbsent(result.stderr, REMOVED_FLAG_TOKEN);
    expect(result.stderr).toContain("--token was removed");
    expect(result.stderr).toContain("--token-file <path>");
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);
});

describe("harpoc-mcp --http --allowed-host (spawned binary)", () => {
  it("refuses a non-loopback bind without --allowed-host before touching any vault", async () => {
    const result = await runMcp(["--http", "--host", "0.0.0.0"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("requires --allowed-host");
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);

  it("refuses an entry carrying a port, naming it", async () => {
    const result = await runMcp(["--http", "--allowed-host", "vault.example:3000"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('Invalid --allowed-host "vault.example:3000"');
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);

  it("refuses --allowed-host without --http", async () => {
    const result = await runMcp(["--allowed-host", "vault.example"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("--allowed-host requires --http");
  }, 30_000);
});

describe("harpoc-mcp --allow-tokenless (spawned binary)", () => {
  it("refuses a valued --allow-tokenless before touching any vault", async () => {
    const result = await runMcp(["--allow-tokenless=no"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain(
      "argument 3 after the program's path is not one harpoc-mcp takes",
    );
    expect(result.stderr).not.toContain(TOKENLESS_WARNING);
    expect(result.stderr).not.toContain("Vault is locked");
  }, 30_000);
});
