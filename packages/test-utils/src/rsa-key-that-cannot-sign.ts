import { generateKeyPairSync } from "node:crypto";
import { pemOf } from "./der-element.js";

/** An RSA key that node reads and cannot sign with: its modulus is even, which no product of its primes is. */
export function rsaKeyThatCannotSign(): string {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const { n } = privateKey.export({ format: "jwk" });
  const modulus = Buffer.from(n as string, "base64url");
  const der = privateKey.export({ type: "pkcs1", format: "der" });
  const last = der.indexOf(modulus) + modulus.length - 1;
  der[last] = (der[last] as number) & 0xfe;
  return pemOf("RSA PRIVATE KEY", der);
}
