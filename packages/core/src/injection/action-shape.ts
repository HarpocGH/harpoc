import type { ImapAction, UseSecretAction } from "@harpoc/shared";
import {
  imapActionSchema,
  isValidName,
  MAX_SSH_KEY_LINE_CHARS,
  renderVaultText,
  VaultError,
} from "@harpoc/shared";
import { isPortNumber, sentPortRefusal } from "./host-port.js";
import { isSshName } from "./ssh-common.js";

export function snapshotAction(action: unknown): unknown {
  try {
    return structuredClone(action);
  } catch {
    throw VaultError.invalidInput("action must be plain data");
  }
}

const CONTEXTS: Record<UseSecretAction["type"], true> = {
  http: true,
  process: true,
  mcp: true,
  database: true,
  git: true,
  ssh: true,
  smtp: true,
  imap: true,
  websocket: true,
  sftp: true,
  docker_registry: true,
};

export function actionShapeRefusal(action: unknown): string | undefined {
  if (typeof action !== "object" || action === null || Array.isArray(action)) {
    return "action must be an object";
  }
  const type: unknown = (action as { type?: unknown }).type;
  if (typeof type !== "string") return `Unsupported action type: ${typeof type}`;
  if (!Object.hasOwn(CONTEXTS, type)) return `Unsupported action type: ${type}`;
  if (type === "ssh") return sshBootstrapShapeRefusal(action as Record<string, unknown>);
  if (type === "sftp") return sftpRenderShapeRefusal(action as Record<string, unknown>);
  if (type === "smtp") return smtpShapeRefusal(action as Record<string, unknown>);
  if (type === "imap") return imapShapeRefusal(action as Record<string, unknown>);
  return undefined;
}

function smtpShapeRefusal(action: Record<string, unknown>): string | undefined {
  for (const field of [action.to, action.cc, action.bcc]) {
    if (field !== undefined && !isStringArray(field)) {
      return "smtp to, cc and bcc must be arrays of strings";
    }
  }
  if (!Array.isArray(action.to) || action.to.length === 0) {
    return "smtp to must name at least one recipient";
  }
  if (typeof action.from !== "string") return "smtp from must be a string";
  if (
    action.security !== undefined &&
    action.security !== "tls" &&
    action.security !== "starttls"
  ) {
    return "smtp security must be tls or starttls";
  }
  return mailPortRefusal(action.port);
}

function imapShapeRefusal(action: Record<string, unknown>): string | undefined {
  if (action.account !== undefined && typeof action.account !== "string") {
    return "imap account must be a string";
  }
  const mailbox = action.mailbox;
  if (
    mailbox !== undefined &&
    (typeof mailbox !== "string" || mailbox.length < 1 || mailbox.length > 255)
  ) {
    return "imap mailbox must be a string of 1 to 255 characters";
  }
  return mailPortRefusal(action.port);
}

function mailPortRefusal(port: unknown): string | undefined {
  const refusal = sentPortRefusal(port);
  return refusal === undefined ? undefined : renderVaultText(refusal);
}

function isStringArray(value: unknown): boolean {
  return Array.isArray(value) && value.findIndex((member) => typeof member !== "string") === -1;
}

const SFTP_RENDER_FORBIDDEN_KEYS = ["host", "user", "port", "remote_path", "local_path"] as const;

function sftpRenderShapeRefusal(action: Record<string, unknown>): string | undefined {
  if (action.operation !== "render") return undefined;
  for (const key of SFTP_RENDER_FORBIDDEN_KEYS) {
    if (action[key] !== undefined) {
      return "an sftp render takes no host, user, port, remote_path or local_path";
    }
  }
  const entry = action.entry;
  if (typeof entry !== "string" || !isValidName(entry)) {
    return "an sftp render's entry must be a name of letters, digits, '_' and '-' of at most 255 characters";
  }
  return undefined;
}

const SSH_BOOTSTRAP_KEYS: Record<string, true> = {
  type: true,
  operation: true,
  host: true,
  user: true,
  port: true,
  public_key: true,
  sudoers: true,
};

function sshBootstrapShapeRefusal(action: Record<string, unknown>): string | undefined {
  if (action.operation === undefined) return undefined;
  if (action.operation !== "bootstrap") return 'ssh operation must be "bootstrap"';
  for (const [key, value] of Object.entries(action)) {
    if (value !== undefined && !Object.hasOwn(SSH_BOOTSTRAP_KEYS, key)) {
      return "an ssh bootstrap takes type, operation, host, user, port, public_key and sudoers alone";
    }
  }
  if (!isSshName(action.host) || !isSshName(action.user)) {
    return "an ssh bootstrap's host and user must be names of letters, digits, '.', '_' and '-'";
  }
  if (action.port !== undefined && !isPortNumber(action.port)) {
    return "an ssh bootstrap's port must be an integer from 1 to 65535";
  }
  if (typeof action.public_key !== "string" || action.public_key.length > MAX_SSH_KEY_LINE_CHARS) {
    return "an ssh bootstrap's public_key must be a string of at most 4096 characters";
  }
  if (action.sudoers !== undefined && typeof action.sudoers !== "boolean") {
    return "an ssh bootstrap's sudoers must be a boolean";
  }
  return undefined;
}

type KeysOf<T> = T extends unknown ? keyof T : never;
type OperationField = Exclude<KeysOf<ImapAction["operation"]>, "kind">;

interface FieldRule {
  safeParse(value: unknown): { success: boolean };
}

const IMAP_FLAGS_REFUSED =
  "imap operation add_flags and remove_flags must be arrays of \\Seen, \\Flagged, \\Answered and \\Deleted";

const OPERATION_FIELD_REFUSED: Record<OperationField, string> = {
  unseen: "imap operation unseen must be a boolean",
  since: "imap operation since must be a date written YYYY-MM-DD",
  from: "imap operation from must be a string of 1 to 320 characters",
  subject: "imap operation subject must be a string of 1 to 998 characters",
  text: "imap operation text must be a string of 1 to 1024 characters",
  uids: "imap operation uids must be an array of 1 to 100 positive integers",
  parts: "imap operation parts must be envelope, headers, text or full",
  add_flags: IMAP_FLAGS_REFUSED,
  remove_flags: IMAP_FLAGS_REFUSED,
  target_mailbox: "imap operation target_mailbox must be a string of 1 to 255 characters",
};

/** Each kind of the imap action schema's operation, with the rule of each field its member names. */
const OPERATION_FIELDS: ReadonlyMap<string, readonly (readonly [OperationField, FieldRule])[]> =
  new Map(
    imapActionSchema.shape.operation.options.map((member) => [
      member.shape.kind.value,
      Object.entries(member.shape).filter(([field]) => field !== "kind") as [
        OperationField,
        FieldRule,
      ][],
    ]),
  );

/**
 * An imap `operation` that is no object of one of the schema's kinds, or a field of its kind the
 * schema refuses, in fixed words for each field; keys its kind does not know are not read.
 */
export function imapOperationRefusal(action: UseSecretAction): string | undefined {
  if (action.type !== "imap") return undefined;
  const operation: unknown = action.operation;
  if (typeof operation === "object" && operation !== null && !Array.isArray(operation)) {
    const kind: unknown = (operation as { kind?: unknown }).kind;
    const fields = typeof kind === "string" ? OPERATION_FIELDS.get(kind) : undefined;
    if (fields !== undefined) {
      for (const [field, rule] of fields) {
        const value: unknown = (operation as Record<string, unknown>)[field];
        if (!rule.safeParse(value).success) return OPERATION_FIELD_REFUSED[field];
      }
      return undefined;
    }
  }
  return "imap operation must be an object with a supported kind";
}
