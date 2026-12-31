import { createPrivateKey } from "node:crypto";
import ssh2 from "ssh2";
import type { ParsedKey } from "ssh2";

const { utils } = ssh2;

const RUN_CHARS = 64;

function bodyLines(pem: string): string[] {
  return pem.split(/\r?\n/).filter((line) => line !== "" && !line.startsWith("-----"));
}

function jwkOf(pem: string) {
  const parsed = utils.parseKey(pem) as ParsedKey;
  return createPrivateKey(parsed.getPrivatePEM()).export({ format: "jwk" });
}

function runs(text: string): string[] {
  return Array.from({ length: Math.max(text.length - RUN_CHARS + 1, 0) }, (_, at) =>
    text.slice(at, at + RUN_CHARS),
  );
}

/** The forms of the key's private part a leak would take: the PEM's body lines, the scalar. */
export function privateKeyNeedles(pem: string): string[] {
  const scalar = Buffer.from(jwkOf(pem).d as string, "base64url");
  return [
    ...bodyLines(pem).filter((line) => line.length >= 16),
    scalar.toString("base64url"),
    scalar.toString("base64"),
    scalar.toString("hex"),
  ];
}

/**
 * For a scan that can meet another key's file: every unencrypted Ed25519 container of OpenSSH's
 * begins with the same 82 characters, so none of these forms lies within them.
 */
export function ownKeyNeedles(pem: string): string[] {
  const lines = bodyLines(pem);
  const body = lines.join("");
  const publicHalf = Buffer.from(jwkOf(pem).x as string, "base64url");
  const headBytes = Buffer.from(body, "base64").indexOf(publicHalf);
  if (headBytes === -1) throw new Error("the container does not hold the key's public half");
  const head = body.slice(0, Math.floor((headBytes * 4) / 3));
  const lineEnds = Math.floor(head.length / (lines[0] as string).length);
  return [
    pem,
    ...runs(lines.join("\n").slice(head.length + lineEnds)),
    ...runs(body.slice(head.length)),
    ...privateKeyNeedles(pem).filter((form) => !head.includes(form)),
  ];
}
