import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SftpAction } from "@harpoc/shared";
import { AuditEventType, ErrorCode } from "@harpoc/shared";
import { expectVaultError } from "@harpoc/test-utils";
import { spawnCaptured } from "./injection/spawn-captured.js";
import type { SpawnCapturedResult } from "./injection/spawn-captured.js";
import { VaultEngine } from "./vault-engine.js";

vi.mock("./crypto/argon2.js", async (importOriginal) =>
  (await import("./__fixtures__/argon2-stub.js")).argon2Stub(importOriginal),
);
vi.mock("./injection/spawn-captured.js", () => ({ spawnCaptured: vi.fn() }));

const OK_RESULT: SpawnCapturedResult = {
  exit_code: 0,
  stdout: "",
  stderr: "",
  timed_out: false,
  truncated: false,
  signal: null,
  spawn_failed: false,
  redacted: false,
};

const KEY_PEM = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
}).privateKey;

const HOST = "deploy.example.com";
const HANDLE = "secret://deploy-key";
const UNREADABLE =
  "the temporary directory's path holds a character the ssh client does not read as written";

const LIST: SftpAction = {
  type: "sftp",
  host: HOST,
  user: "deploy",
  operation: "list",
  remote_path: "/srv/reports",
};

const spawnMock = vi.mocked(spawnCaptured);

let tempDir: string;
let percent: string;
let savedPath: string | undefined;
let savedTemp: { TMPDIR?: string; TMP?: string; TEMP?: string };
let engine: VaultEngine;

function overrideTempEnv(dir: string): { TMPDIR?: string; TMP?: string; TEMP?: string } {
  const saved = { TMPDIR: process.env.TMPDIR, TMP: process.env.TMP, TEMP: process.env.TEMP };
  process.env.TMPDIR = dir;
  process.env.TMP = dir;
  process.env.TEMP = dir;
  return saved;
}

function restoreTempEnv(saved: { TMPDIR?: string; TMP?: string; TEMP?: string }): void {
  if (saved.TMPDIR === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = saved.TMPDIR;
  if (saved.TMP === undefined) delete process.env.TMP;
  else process.env.TMP = saved.TMP;
  if (saved.TEMP === undefined) delete process.env.TEMP;
  else process.env.TEMP = saved.TEMP;
}

beforeEach(async () => {
  tempDir = realpathSync.native(mkdtempSync(join(tmpdir(), "harpoc-sftp-temp-engine-")));
  percent = join(tempDir, "a%b");
  const binDir = join(tempDir, "bin");
  for (const dir of ["vault", "session", "bin", "a%b"]) mkdirSync(join(tempDir, dir));
  const sftpPath = join(binDir, process.platform === "win32" ? "sftp.exe" : "sftp");
  writeFileSync(sftpPath, "", { mode: 0o755 });
  savedPath = process.env.PATH;
  process.env.PATH = binDir + delimiter + (savedPath ?? "");
  spawnMock.mockReset();
  spawnMock.mockResolvedValue(OK_RESULT);
  engine = new VaultEngine({
    dbPath: join(tempDir, "vault", "test.vault.db"),
    sessionPath: join(tempDir, "session", "session.json"),
  });
  await engine.initVault("password");
  await engine.createSecret({
    name: "deploy-key",
    type: "api_key",
    value: new Uint8Array(Buffer.from(KEY_PEM)),
  });
  await engine.setInjectionPolicy(HANDLE, {
    host_allowlist: [HOST],
    command_allowlist: [sftpPath],
  });
  await engine.setConnectionConfig(HANDLE, {
    ssh: { known_hosts: [`${HOST} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA`] },
  });
  savedTemp = overrideTempEnv(percent);
});

afterEach(async () => {
  restoreTempEnv(savedTemp);
  if (savedPath === undefined) delete process.env.PATH;
  else process.env.PATH = savedPath;
  await engine.destroy();
  rmSync(tempDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

describe("VaultEngine sftp: a temporary directory the ssh client would not read as written", () => {
  it("a % in its name: refused FILE_IO_ERROR before any spawn, one failed row, the path in neither, nothing left", async () => {
    const err = await expectVaultError(
      () => engine.useSecret(HANDLE, LIST),
      ErrorCode.FILE_IO_ERROR,
    );

    expect(err.message).toBe(UNREADABLE);
    expect(err.details).toBeUndefined();
    expect(spawnMock).not.toHaveBeenCalled();
    const secretId = await engine.resolveSecretId(HANDLE);
    const rows = engine.queryAudit({ secretId, eventType: AuditEventType.SECRET_USE });
    expect(rows.map((row) => ({ success: row.success, detail: row.detail }))).toStrictEqual([
      {
        success: false,
        detail: {
          context: "sftp",
          host: HOST,
          operation: "list",
          port: null,
          remote_path: "/srv/reports",
          local_path: null,
          network_isolation: false,
          fs_isolation: false,
          error: ErrorCode.FILE_IO_ERROR,
        },
      },
    ]);
    expect(JSON.stringify(rows).includes("a%b")).toBe(false);
    expect(readdirSync(percent)).toEqual([]);
  });
});
