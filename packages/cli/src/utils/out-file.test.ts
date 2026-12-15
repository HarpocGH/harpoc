import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, lstatSync: vi.fn(actual.lstatSync) };
});

import { assertNewOutFile } from "./out-file.js";

const NODE_TEXT = "node-own-text-3c9e";
const FLAG_AS_PATH = "--out: a flag, not a path (give a path that starts with a dash as ./-name)";

async function refusal(out: string, noun: "token" | "unlock key" | "anchor"): Promise<string> {
  const err = await expectVaultError(() => assertNewOutFile(out, noun), ErrorCode.INVALID_INPUT);
  return err.message;
}

function unsearchable(): never {
  const err: NodeJS.ErrnoException = new Error(`EACCES: ${NODE_TEXT}`);
  err.code = "EACCES";
  throw err;
}

describe.each(["token", "unlock key", "anchor"] as const)("assertNewOutFile — the %s", (noun) => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harpoc-out-file-"));
  });

  afterEach(() => {
    vi.mocked(lstatSync).mockReset();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("refuses an empty or blank path first", async () => {
    expect(await refusal("", noun)).toBe("--out: empty path");
    expect(await refusal("   ", noun)).toBe("--out: empty path");
  });

  it("refuses a dash-led value as a flag before its directory is looked at", async () => {
    expect(await refusal("--json", noun)).toBe(FLAG_AS_PATH);
    expect(await refusal("-k", noun)).toBe(FLAG_AS_PATH);
    expect(await refusal(join("-no-such-dir", "name"), noun)).toBe(FLAG_AS_PATH);
  });

  it("refuses a path whose directory does not exist, naming the resolved directory, before the path is checked", async () => {
    expect(await refusal(join(dir, "missing", "name"), noun)).toBe(
      `--out: no such directory: ${join(dir, "missing")}`,
    );
    writeFileSync(join(dir, "plain-file"), "keep-me\n", "utf8");
    expect(await refusal(join(dir, "plain-file", "name"), noun)).toBe(
      `--out: no such directory: ${join(dir, "plain-file")}`,
    );
    vi.mocked(lstatSync).mockImplementationOnce(unsearchable);
    expect(await refusal(join(dir, "missing-too", "name"), noun)).toBe(
      `--out: no such directory: ${join(dir, "missing-too")}`,
    );
    expect(vi.mocked(lstatSync)).toHaveBeenCalledTimes(0);
  });

  it("refuses a path it cannot check, naming the path and never the errno's text", async () => {
    const out = join(dir, "unsearchable");
    vi.mocked(lstatSync).mockImplementationOnce(unsearchable);
    expect(await refusal(out, noun)).toBe(
      `--out: cannot check ${out} (is its directory searchable?)`,
    );
  });

  it("refuses an existing entry, a file or a directory, and leaves it as it was", async () => {
    const file = join(dir, "taken");
    writeFileSync(file, "keep-me\n", "utf8");
    expect(await refusal(file, noun)).toBe(
      `--out: ${file} exists; the ${noun} is written to a new file only`,
    );
    expect(readFileSync(file, "utf8")).toBe("keep-me\n");
    const sub = join(dir, "sub");
    mkdirSync(sub);
    expect(await refusal(sub, noun)).toBe(
      `--out: ${sub} exists; the ${noun} is written to a new file only`,
    );
  });

  it.skipIf(process.platform === "win32")(
    "refuses a dangling symlink as an existing entry (POSIX: win32 makes no link without a privilege)",
    async () => {
      const link = join(dir, "planted-link");
      symlinkSync(join(dir, "missing-target"), link);
      expect(await refusal(link, noun)).toBe(
        `--out: ${link} exists; the ${noun} is written to a new file only`,
      );
    },
  );

  it("returns for a free path in an existing directory and creates nothing", () => {
    expect(assertNewOutFile(join(dir, "free"), noun)).toBeUndefined();
    expect(readdirSync(dir)).toEqual([]);
  });
});
