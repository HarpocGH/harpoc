import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Command } from "commander";
import { describe, expect, it } from "vitest";
import { buildProgram } from "../program.js";
import {
  DEFAULT_BACKUP_INTERVAL_MINUTES,
  DEFAULT_BACKUP_KEEP,
  DEFAULT_CA_DAYS,
  DEFAULT_CLASSICAL_CA_DAYS,
  DEFAULT_PROXY_PORT,
  DEFAULT_UNCONSTRAINED_CA_DAYS,
  MAX_BACKUP_INTERVAL_MINUTES,
  MAX_BACKUP_KEEP,
  MAX_CA_DAYS,
  MAX_PASS_RATE,
  MAX_PASS_TUNNELS,
  MAX_PORT,
  MAX_PROXY_TIMEOUT_SECONDS,
  MAX_RENEW_BEFORE_DAYS,
  MAX_TRUST_UID,
  MAX_UNCONSTRAINED_CA_DAYS,
  MIN_BACKUP_INTERVAL_MINUTES,
  MIN_BACKUP_KEEP,
  MIN_CA_DAYS,
  MIN_PASS_RATE,
  MIN_PASS_TUNNELS,
  MIN_PORT,
  MIN_PROXY_TIMEOUT_SECONDS,
  MIN_RENEW_BEFORE_DAYS,
  MIN_TRUST_UID,
} from "./option-bounds.js";

function collectSources(dir: URL, prefix = ""): { path: string; url: URL }[] {
  const found: { path: string; url: URL }[] = [];
  for (const entry of readdirSync(fileURLToPath(dir), { withFileTypes: true })) {
    if (entry.isDirectory()) {
      found.push(...collectSources(new URL(`${entry.name}/`, dir), `${prefix}${entry.name}/`));
    } else if (
      entry.name.endsWith(".ts") &&
      !entry.name.endsWith(".test.ts") &&
      !entry.name.endsWith(".spec.ts") &&
      !entry.name.endsWith(".d.ts")
    ) {
      found.push({ path: `${prefix}${entry.name}`, url: new URL(entry.name, dir) });
    }
  }
  return found;
}

describe("option-bounds", () => {
  it("names the four bounds", () => {
    expect(MIN_PORT).toBe(1);
    expect(MAX_PORT).toBe(65535);
    expect(MIN_RENEW_BEFORE_DAYS).toBe(1);
    expect(MAX_RENEW_BEFORE_DAYS).toBe(365);
  });

  it("the help of --renew-before-days says how much of the window counts, on each command that has it", () => {
    const helps = new Map<string, string>();
    const visit = (command: Command, path: string): void => {
      if (command.options.some((option) => option.long === "--renew-before-days")) {
        helps.set(path, command.helpInformation().replace(/\s+/g, " "));
      }
      for (const child of command.commands) visit(child, `${path} ${child.name()}`);
    };
    visit(buildProgram(), "harpoc");

    expect([...helps.keys()].sort()).toEqual(["harpoc cert import", "harpoc cert issue"]);
    for (const help of helps.values()) {
      expect(help).toContain(
        '--renew-before-days <n> Renewal window in days; at most a third of the certificate\'s lifetime counts, half if it lives under ten days (default: "30")',
      );
    }
  });

  it("names the egress proxy's default port", () => {
    expect(DEFAULT_PROXY_PORT).toBe(3128);
  });

  it("names the Harpoc CA's lifetime bounds: 1–3650 days, 3650 by default, the classical one 365; the fallback 1–30, 7 by default", () => {
    expect(MIN_CA_DAYS).toBe(1);
    expect(MAX_CA_DAYS).toBe(3650);
    expect(DEFAULT_CA_DAYS).toBe(3650);
    expect(DEFAULT_CLASSICAL_CA_DAYS).toBe(365);
    expect(DEFAULT_UNCONSTRAINED_CA_DAYS).toBe(7);
    expect(MAX_UNCONSTRAINED_CA_DAYS).toBe(30);
  });

  it("names the backup schedule's bounds: every 5–10080 minutes, 1440 by default; 1–365 copies kept, 7 by default", () => {
    expect(MIN_BACKUP_INTERVAL_MINUTES).toBe(5);
    expect(MAX_BACKUP_INTERVAL_MINUTES).toBe(10_080);
    expect(DEFAULT_BACKUP_INTERVAL_MINUTES).toBe(1_440);
    expect(MIN_BACKUP_KEEP).toBe(1);
    expect(MAX_BACKUP_KEEP).toBe(365);
    expect(DEFAULT_BACKUP_KEEP).toBe(7);
  });

  it("names the egress proxy's upstream limits: 1-3600 seconds each", () => {
    expect(MIN_PROXY_TIMEOUT_SECONDS).toBe(1);
    expect(MAX_PROXY_TIMEOUT_SECONDS).toBe(3600);
  });

  it("names a trusted uid's bounds: 1-4294967294, root and the kernel's (uid_t)-1 outside", () => {
    expect(MIN_TRUST_UID).toBe(1);
    expect(MAX_TRUST_UID).toBe(4_294_967_294);
  });

  it("names a blind-tunnel spec's bounds: tunnels 1-256, rate 1-1200 a minute", () => {
    expect(MIN_PASS_TUNNELS).toBe(1);
    expect(MAX_PASS_TUNNELS).toBe(256);
    expect(MIN_PASS_RATE).toBe(1);
    expect(MAX_PASS_RATE).toBe(1_200);
  });

  it("no command declares a bound of its own (tripwire)", () => {
    const declaration =
      /^\s*(?:export )?const (?:MIN|MAX|DEFAULT)_(?:PORT|RENEW_BEFORE_DAYS|CA_DAYS|CLASSICAL_CA_DAYS|UNCONSTRAINED_CA_DAYS|BACKUP_INTERVAL_MINUTES|BACKUP_KEEP|PROXY_TIMEOUT_SECONDS|TRUST_UID|PASS_TUNNELS|PASS_RATE)\b/m;
    const offenders = collectSources(new URL("../commands/", import.meta.url))
      .filter(({ url }) => declaration.test(readFileSync(url, "utf8")))
      .map(({ path }) => path)
      .sort();
    expect(offenders).toEqual([]);
  });
});
