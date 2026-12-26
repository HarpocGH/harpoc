import { readFileSync } from "node:fs";
import type { ProxyCaOptions } from "../ca.js";

const CORE_CERTS = new URL("../../../core/src/__fixtures__/certs/", import.meta.url);

const corePem = (name: string): string => readFileSync(new URL(name, CORE_CERTS), "utf8");

/** Core's CA on EC P-256, which `createCa` no longer makes: its names are `api.github.com` and `127.0.0.1`. */
export function p256Ca(): Pick<ProxyCaOptions, "certPem" | "keyPem"> {
  return {
    certPem: corePem("proxy-ca-intermediate.pem"),
    keyPem: corePem("proxy-ca-intermediate-key.pem"),
  };
}

/** The root of `p256Ca`. */
export const p256Root = (): string => corePem("proxy-ca-root.pem");
