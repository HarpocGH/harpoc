import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { listTree } from "./tree-listing.js";
import { retireTemplate } from "./vault-template.js";
import type { VaultTemplate } from "./vault-template.js";

const WRITTEN_TO = "the vault template was written to or removed";

describe("retireTemplate", () => {
  let template: VaultTemplate;

  beforeEach(() => {
    const dir = mkdtempSync(join(tmpdir(), "harpoc-template-"));
    writeFileSync(join(dir, "default.vault.db"), "rows");
    writeFileSync(join(dir, "session.json"), "{}");
    template = { dir, listing: listTree(dir) };
  });

  afterEach(() => {
    rmSync(template.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("passes a template that is as it was built, and removes its directory", () => {
    retireTemplate(template);
    expect(existsSync(template.dir)).toBe(false);
  });

  it("fails on a file whose bytes changed at the same length, and removes the directory all the same", () => {
    writeFileSync(join(template.dir, "default.vault.db"), "Rows");
    expect(() => retireTemplate(template)).toThrow(WRITTEN_TO);
    expect(existsSync(template.dir)).toBe(false);
  });

  it("fails on a file whose mode changed at the same bytes", () => {
    chmodSync(join(template.dir, "session.json"), 0o400);
    expect(() => retireTemplate(template)).toThrow(WRITTEN_TO);
  });

  it("fails on a directory that is gone", () => {
    rmSync(template.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    expect(() => retireTemplate(template)).toThrow(WRITTEN_TO);
  });

  it("fails on a directory left in the template, the lock of a session file, in its own words", () => {
    mkdirSync(join(template.dir, "session.json.lock"));
    expect(() => retireTemplate(template)).toThrow(WRITTEN_TO);
  });

  it("returns for a template that was never built", () => {
    expect(() => retireTemplate(undefined)).not.toThrow();
  });
});
