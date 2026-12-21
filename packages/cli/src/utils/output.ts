import { ErrorCode, VaultError, failureText } from "@harpoc/shared";
import { escapeForTerminal, jsonTextForTerminal } from "./terminal-escape.js";

/** The escape of a text printer's line: a line feed as `\n`, a backslash single, so a path reads as typed. */
export const ONE_LINE = { lineFeed: "escape", backslash: "keep" } as const;

/**
 * Print a table of objects to stdout, each cell through `escapeForTerminal` (`ONE_LINE`).
 */
export function printTable(rows: Record<string, unknown>[]): void {
  if (rows.length === 0) {
    console.log("No results.");
    return;
  }

  const firstRow = rows[0];
  if (!firstRow) return;

  const keys = Object.keys(firstRow);
  const cells = rows.map((row) => keys.map((key) => formatCell(row[key])));
  const widths = keys.map((key, i) =>
    cells.reduce((max, line) => Math.max(max, (line[i] ?? "").length), key.length),
  );

  // Header
  const header = keys.map((key, i) => key.padEnd(widths[i] ?? 0)).join("  ");
  const separator = widths.map((w) => "-".repeat(w)).join("  ");
  console.log(header);
  console.log(separator);

  // Rows
  for (const line of cells) {
    console.log(line.map((cell, i) => cell.padEnd(widths[i] ?? 0)).join("  "));
  }
}

/**
 * Print data as JSON to stdout, through `jsonTextForTerminal`: it parses to the same value. A value
 * JSON writes nothing for prints `undefined`, as `console.log` prints it.
 */
export function printJson(data: unknown): void {
  const text: string | undefined = JSON.stringify(data, null, 2);
  console.log(text === undefined ? text : jsonTextForTerminal(text));
}

/**
 * Print a single key-value record, each value through `escapeForTerminal` (`ONE_LINE`).
 */
export function printRecord(record: Record<string, unknown>): void {
  const maxKeyLen = Math.max(...Object.keys(record).map((k) => k.length));
  for (const [key, value] of Object.entries(record)) {
    console.log(`${key.padEnd(maxKeyLen)}  ${formatCell(value)}`);
  }
}

/**
 * Print a success message to stderr, through `escapeForTerminal` (`ONE_LINE`).
 */
export function printSuccess(message: string): void {
  console.error(`OK: ${escapeForTerminal(message, ONE_LINE)}`);
}

const UNEXPECTED_FAILURE = "the command failed unexpectedly";

/**
 * The text `handleError` prints after `Error: ` outside `--json`, through `escapeForTerminal`
 * (`ONE_LINE`).
 */
export function errorText(err: unknown): string {
  return escapeForTerminal(
    err instanceof VaultError ? formatVaultError(err) : failureText(err, UNEXPECTED_FAILURE),
    ONE_LINE,
  );
}

/** The text the binary's last resort prints after `Fatal: `, through `escapeForTerminal` (`ONE_LINE`). */
export function fatalText(err: unknown): string {
  return escapeForTerminal(failureText(err, "the process failed unexpectedly"), ONE_LINE);
}

/**
 * Print an error message to stderr and exit; under `--json` the envelope through
 * `jsonTextForTerminal`.
 */
export function handleError(err: unknown, json = false): never {
  if (!json) {
    console.error(`Error: ${errorText(err)}`);
  } else if (err instanceof VaultError) {
    console.error(jsonTextForTerminal(JSON.stringify({ error: err.code, message: err.message })));
  } else {
    console.error(
      jsonTextForTerminal(
        JSON.stringify({ error: "UNKNOWN", message: failureText(err, UNEXPECTED_FAILURE) }),
      ),
    );
  }
  process.exit(1);
}

function formatVaultError(err: VaultError): string {
  switch (err.code) {
    case ErrorCode.VAULT_LOCKED:
      return "Vault is locked. Run 'harpoc unlock' first.";
    case ErrorCode.VAULT_NOT_FOUND:
      return "No vault found. Run 'harpoc init' to create one.";
    case ErrorCode.INVALID_PASSWORD:
      return "Invalid password.";
    case ErrorCode.LOCKOUT_ACTIVE: {
      const retryMs = (err.details?.retry_after_ms as number) ?? 0;
      const retrySec = Math.ceil(retryMs / 1000);
      return `Account locked. Try again in ${retrySec}s.`;
    }
    case ErrorCode.SECRET_NOT_FOUND:
      return err.message;
    case ErrorCode.DUPLICATE_SECRET:
      return err.message;
    default:
      return `[${err.code}] ${err.message}`;
  }
}

function formatCell(value: unknown): string {
  if (value === null || value === undefined) return "-";
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "number") return String(value);
  return escapeForTerminal(String(value), ONE_LINE);
}

/**
 * Format a Unix timestamp (seconds or milliseconds) to a readable date string; a time a `Date`
 * cannot hold prints as its number.
 */
export function formatTimestamp(ts: number | null): string {
  if (ts === null) return "-";
  // If the timestamp looks like seconds (< 10 billion), convert to ms
  const ms = ts < 1e10 ? ts * 1000 : ts;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return String(ts);
  return date
    .toISOString()
    .replace("T", " ")
    .replace(/\.\d{3}Z$/, "Z");
}
