import { readFileSync, writeFileSync } from "node:fs";
import type { Command } from "commander";
import type {
  AuditChainVerification,
  AuditCounts,
  DecryptedAuditEvent,
  VaultEngine,
} from "@harpoc/core";
import type { AuditChainAnchor, AuditEventType, PrincipalType } from "@harpoc/shared";
import {
  ErrorCode,
  VaultError,
  auditChainAnchorSchema,
  auditEventTypeSchema,
  auditQuerySchema,
  auditScopeFromToken,
  errnoOf,
} from "@harpoc/shared";
import { resolveVaultDir, loadUnlockedEngine } from "../utils/vault-loader.js";
import { handleError, printTable, printJson, formatTimestamp } from "../utils/output.js";
import {
  resolveTokenCaller,
  TOKEN_OPTION_DESCRIPTION,
  type ResolvedToken,
} from "../utils/token-caller.js";
import { parsePositiveInteger } from "../utils/options.js";
import { assertNewOutFile } from "../utils/out-file.js";
import { restModeOf, restModeUnsupported, runRestMode } from "../utils/rest-mode.js";
import { escapeForTerminal, jsonTextForTerminal } from "../utils/terminal-escape.js";

const OFF_HOST_GUIDANCE =
  "Store this anchor OFF-HOST (another machine, a sync target the attacker cannot write, or paper).\n" +
  "An attacker who can modify the vault database can likely also modify files beside it — " +
  "an anchor on the same disk detects nothing.";

function readAnchorFile(path: string): AuditChainAnchor {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    throw VaultError.invalidInput(`Cannot read anchor file: ${path}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw VaultError.invalidInput(`Anchor file is not valid JSON: ${path}`);
  }
  const result = auditChainAnchorSchema.safeParse(parsed);
  if (!result.success) {
    throw VaultError.invalidInput(
      `Not a valid harpoc audit anchor (expected format "harpoc-audit-anchor/1"): ${path}`,
    );
  }
  return result.data;
}

function tailLine(tail: AuditChainAnchor | null): string {
  if (!tail) return "Tail link: none (no chained audit rows).";
  return `Tail link: row ${tail.last_id} · hmac ${tail.row_hmac} · ${formatTimestamp(tail.timestamp)}`;
}

/** An event-type option judged against the enum; the refusal names the option, never the value. */
function parseEventTypeOption(
  value: string | undefined,
  option: string,
): AuditEventType | undefined {
  if (value === undefined) return undefined;
  const parsed = auditEventTypeSchema.safeParse(value);
  if (!parsed.success) throw VaultError.invalidInput(`${option}: not an audit event type`);
  return parsed.data;
}

function parseDateOption(value: string | undefined, option: string): number | undefined {
  if (value === undefined) return undefined;
  const time = new Date(value).getTime();
  if (Number.isNaN(time)) {
    throw VaultError.invalidInput(
      `${option} must be a valid date (e.g. 2026-07-01 or 2026-07-01T12:00:00Z)`,
    );
  }
  if (time < 0) {
    throw VaultError.invalidInput(`${option} must not be earlier than 1970-01-01T00:00:00Z`);
  }
  return time;
}

/** `--principal <type>:<id>`, split at the first colon and judged as the REST route judges the pair. */
function parsePrincipalOption(value: string | undefined): {
  principalType?: PrincipalType;
  principalId?: string;
} {
  if (value === undefined) return {};
  const colon = value.indexOf(":");
  if (colon !== -1) {
    const type = auditQuerySchema.shape.principal_type.safeParse(value.slice(0, colon));
    const id = auditQuerySchema.shape.principal_id.safeParse(value.slice(colon + 1));
    if (type.success && id.success) return { principalType: type.data, principalId: id.data };
  }
  throw VaultError.invalidInput(
    "--principal: not <type>:<id> (the type agent, tool, project or user)",
  );
}

/**
 * A detail value no reader takes for a second pair: compact JSON where it is no scalar or could
 * spell one, which reads back as JSON; any other bare, which then holds no backslash of its own.
 */
function detailValue(value: unknown): string {
  const json =
    typeof value === "string"
      ? value === "" || /[ ="\\]/.test(value)
      : value !== null && typeof value === "object";
  if (json) return jsonTextForTerminal(JSON.stringify(value));
  return escapeForTerminal(String(value), { lineFeed: "escape" });
}

/** The detail as `key=value` pairs in stored order, one line a terminal shows as it is. */
function detailCell(event: DecryptedAuditEvent): string {
  if (event.detail_unreadable) return "(unreadable)";
  if (event.detail === null) return "-";
  return Object.entries(event.detail)
    .map(
      ([key, value]) => `${escapeForTerminal(key, { lineFeed: "escape" })}=${detailValue(value)}`,
    )
    .join(" ");
}

/** A claimed token is refused the vault-wide chain, its governance row written first. */
function refuseClaimedToken(
  engine: Pick<VaultEngine, "auditGovernanceRefusal">,
  resolved: ResolvedToken | undefined,
  operation: string,
): void {
  if (resolved && (resolved.payload.project || resolved.payload.secrets?.length)) {
    engine.auditGovernanceRefusal(resolved.caller, operation);
    throw VaultError.accessDenied("governance requires an unscoped admin token");
  }
}

/** The audit events: the table, with a Detail column under `--detail`, or the events as JSON under `--json`. */
function printAuditEvents(
  events: DecryptedAuditEvent[],
  options: { json?: boolean; detail?: boolean },
): void {
  if (options.json) {
    printJson(events);
  } else {
    // NULL principal columns render "-", never "local": rows written
    // before attribution shipped are NULL regardless of caller, so
    // NULL ⇒ trusted-local holds only for post-upgrade rows.
    const rows = events.map((e) => ({
      ID: e.id,
      Time: formatTimestamp(e.timestamp),
      Event: e.event_type,
      Secret: e.secret_id ?? "-",
      Principal: e.principal_type && e.principal_id ? `${e.principal_type}:${e.principal_id}` : "-",
      IP: e.ip_address ?? "-",
      Session: e.session_id ? e.session_id.slice(0, 8) + "..." : "-",
      Success: e.success ? "yes" : "no",
      ...(options.detail ? { Detail: detailCell(e) } : {}),
    }));
    printTable(rows);
  }
}

/** The counts: a line per event type and the total, which an empty trail prints as 0; under `--json` the object. */
function printAuditCounts(counts: AuditCounts, json: boolean | undefined): void {
  if (json) {
    printJson(counts);
    return;
  }
  if (counts.by_event.length > 0) {
    printTable(
      counts.by_event.map((count) => ({
        Event: count.event_type,
        Succeeded: count.succeeded,
        Failed: count.failed,
        Total: count.succeeded + count.failed,
      })),
    );
  }
  console.log(`Total: ${counts.total}`);
}

/** The chain's verdict: the OK line on stdout, or the BROKEN line on stderr. */
function printChainVerdict(
  report: Pick<AuditChainVerification, "checked" | "firstBrokenId">,
): void {
  if (report.firstBrokenId === null) {
    console.log(`Audit chain OK — ${report.checked} row(s) verified.`);
  } else {
    console.error(
      `Audit chain BROKEN at row ${report.firstBrokenId} — ${report.checked} verified.`,
    );
  }
}

export function registerAuditCommand(program: Command): void {
  const audit = program
    .command("audit")
    .description("Query the audit log")
    .option("--secret <id>", "Filter by secret ID")
    .option("--event <type>", "Filter by event type")
    .option("--exclude-event <type>", "Exclude an event type")
    .option("--since <date>", "Filter events after date (ISO 8601)")
    .option("--until <date>", "Filter events up to date (ISO 8601)")
    .option("--principal <type>:<id>", "Filter by principal (e.g. agent:deploy-bot)")
    .option("--failed", "Only failed events")
    .option("--limit <count>", "Maximum number of events", "50")
    .option("--detail", "Add each event's detail as a last column")
    .option("--count", "Count the events per type instead of listing them (no --limit)")
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(
      async (
        options: {
          secret?: string;
          event?: string;
          excludeEvent?: string;
          since?: string;
          until?: string;
          principal?: string;
          failed?: boolean;
          limit?: string;
          detail?: boolean;
          count?: boolean;
          json?: boolean;
          token?: string;
        },
        cmd: Command,
      ) => {
        const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
        try {
          if (options.count && cmd.getOptionValueSource("limit") === "cli") {
            throw VaultError.invalidInput(
              "--count counts every row the filters admit and takes no --limit",
            );
          }
          const limit = parsePositiveInteger(
            options.limit ?? "50",
            "--limit must be a positive number",
          );
          if (!Number.isSafeInteger(limit)) {
            throw VaultError.invalidInput(`--limit must be at most ${Number.MAX_SAFE_INTEGER}`);
          }

          const since = parseDateOption(options.since, "--since");
          const until = parseDateOption(options.until, "--until");
          const eventType = parseEventTypeOption(options.event, "--event");
          const excludeEventType = parseEventTypeOption(options.excludeEvent, "--exclude-event");
          if (
            options.secret !== undefined &&
            !auditQuerySchema.shape.secret_id.safeParse(options.secret).success
          ) {
            throw VaultError.invalidInput("--secret: not a secret id");
          }
          const filters = {
            secretId: options.secret,
            eventType,
            excludeEventType,
            since,
            until,
            ...parsePrincipalOption(options.principal),
            success: options.failed ? false : undefined,
          };

          const rest = restModeOf(cmd);
          if (rest) {
            if (options.count) throw restModeUnsupported("audit --count");
            await runRestMode(rest, async (client) => {
              printAuditEvents(await client.queryAudit({ ...filters, limit }), options);
            });
            return;
          }

          const engine = await loadUnlockedEngine(vaultDir);
          try {
            const tokenValue =
              options.token ??
              (cmd.optsWithGlobals() as { token?: string }).token ??
              process.env.HARPOC_TOKEN;
            const resolved = resolveTokenCaller(
              engine,
              { permission: "admin" },
              tokenValue,
              "audit",
            );

            const scope = resolved ? auditScopeFromToken(resolved.payload) : undefined;
            if (options.count) {
              printAuditCounts(engine.countAudit(filters, scope, resolved?.caller), options.json);
            } else {
              printAuditEvents(
                engine.queryAudit({ ...filters, limit }, scope, resolved?.caller),
                options,
              );
            }
          } finally {
            await engine.destroy();
          }
        } catch (err) {
          handleError(err, options.json);
        }
      },
    );

  audit
    .command("anchor")
    .description("Export the audit-chain tail link for off-host storage")
    .option("--out <file>", "Write the anchor to a file instead of stdout")
    .option("--json", "Output as JSON (the default output is already JSON)")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (options: { out?: string; json?: boolean; token?: string }, cmd: Command) => {
      // The parent `audit` command declares --json too, and commander binds a
      // post-subcommand --json to the parent — read it through the merged view.
      const json = Boolean(options.json ?? cmd.optsWithGlobals().json);
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        if (options.out !== undefined) assertNewOutFile(options.out, "anchor");
        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const tokenValue =
            options.token ??
            (cmd.optsWithGlobals() as { token?: string }).token ??
            process.env.HARPOC_TOKEN;
          const resolved = resolveTokenCaller(
            engine,
            { permission: "admin" },
            tokenValue,
            "audit anchor",
          );
          refuseClaimedToken(engine, resolved, "audit anchor");

          const anchor = engine.getAuditChainTail(resolved?.caller);
          if (!anchor) {
            throw new VaultError(
              ErrorCode.VAULT_CORRUPTED,
              "No anchorable audit chain tail — the log is empty or its last row carries no link (run harpoc audit verify).",
            );
          }
          const payload = JSON.stringify(anchor, null, 2);
          if (options.out !== undefined) {
            try {
              writeFileSync(options.out, payload + "\n", { encoding: "utf8", flag: "wx" });
            } catch (err) {
              throw new VaultError(
                ErrorCode.FILE_IO_ERROR,
                `could not write the anchor file ${options.out} (${errnoOf(err) ?? "unknown error"})`,
              );
            }
            console.error(`Anchor written to ${options.out} (row ${anchor.last_id}).`);
          } else {
            console.log(payload);
          }
          console.error(OFF_HOST_GUIDANCE);
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, json);
      }
    });

  audit
    .command("verify")
    .description("Verify the audit log tamper-evidence chain")
    .option(
      "--anchor <file>",
      "Also check the chain against a previously exported anchor (detects tail truncation and rollback)",
    )
    .option("--json", "Output as JSON")
    .option("--token <jwt>", TOKEN_OPTION_DESCRIPTION)
    .action(async (options: { anchor?: string; json?: boolean; token?: string }, cmd: Command) => {
      // Same parent/child --json collision as `audit anchor` — use the merged view.
      const json = Boolean(options.json ?? cmd.optsWithGlobals().json);
      const vaultDir = resolveVaultDir(cmd.optsWithGlobals().vaultDir);
      try {
        const rest = restModeOf(cmd);
        if (rest) {
          if (options.anchor !== undefined) throw restModeUnsupported("audit verify --anchor");
          await runRestMode(rest, async (client) => {
            const report = await client.verifyAuditChain();
            if (json) {
              printJson(report);
            } else {
              printChainVerdict(report);
            }
            if (!report.valid) {
              process.exitCode = 1;
            }
          });
          return;
        }

        const engine = await loadUnlockedEngine(vaultDir);
        try {
          const tokenValue =
            options.token ??
            (cmd.optsWithGlobals() as { token?: string }).token ??
            process.env.HARPOC_TOKEN;
          const resolved = resolveTokenCaller(
            engine,
            { permission: "admin" },
            tokenValue,
            "audit verify",
          );
          refuseClaimedToken(engine, resolved, "audit verify");

          const anchor = options.anchor ? readAnchorFile(options.anchor) : undefined;
          const result = engine.verifyAuditChain(anchor ? { anchor } : undefined, resolved?.caller);
          if (json) {
            printJson(result);
          } else {
            console.log(tailLine(result.tail));
            // Chain and anchor are independent signals — report both, always.
            printChainVerdict(result);
            if (result.anchor) {
              if (result.anchor.status === "ok") {
                console.log(`Anchor OK — row ${result.anchor.lastId} intact.`);
              } else {
                console.error(
                  `Audit chain FAILS the anchor check — anchored row ${result.anchor.lastId} ` +
                    `${result.anchor.status === "row_missing" ? "is missing" : "was altered"}: ` +
                    "the newest rows were deleted or the database was rolled back.",
                );
              }
            }
          }
          if (!result.valid) {
            process.exitCode = 1;
          }
        } finally {
          await engine.destroy();
        }
      } catch (err) {
        handleError(err, json);
      }
    });
}
