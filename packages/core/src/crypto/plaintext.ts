import { decrypt, encrypt } from "./aes-gcm.js";
import { wipeBuffer } from "./random.js";

/** A value's UTF-8 text, read through a view of its buffer: no copy is made. */
export function textOf(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("utf8");
}

/**
 * `text` encoded into a buffer of its own, never node's shared pool, from which `Buffer.from`
 * carves a short copy that later allocations are handed unzeroed. Its backing is as long as
 * `Buffer.byteLength` estimates, and a tail that a base64 or hex text decodes short of that
 * stays zero. The caller zeroes it once used.
 */
export function ownBytes(text: string, encoding: BufferEncoding): Buffer {
  const bytes = Buffer.alloc(Buffer.byteLength(text, encoding));
  return bytes.subarray(0, bytes.write(text, encoding));
}

/**
 * Hands a synchronous `use` `text` encoded by {@link ownBytes} and zeroes that buffer once `use`
 * returns or throws, so `use` must not answer `bytes` or a view of them. A `use` whose type
 * answers a promise does not compile, since its later reads would find the buffer zeroed; one
 * typed to answer `any` or `void` is not refused, whatever it returns.
 */
export function withOwnBytes<T>(
  text: string,
  encoding: BufferEncoding,
  use: (bytes: Buffer) => T extends PromiseLike<unknown> ? never : T,
): T {
  const bytes = ownBytes(text, encoding);
  try {
    return use(bytes);
  } finally {
    wipeBuffer(bytes);
  }
}

/** A decrypted UTF-8 value as a string; the plaintext buffer is zeroed once it is read. */
export function decryptText(
  key: Uint8Array,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  tag: Uint8Array,
  aad: string,
): string {
  const plaintext = decrypt(key, ciphertext, iv, tag, aad);
  try {
    return textOf(plaintext);
  } finally {
    wipeBuffer(plaintext);
  }
}

/** A UTF-8 text encrypted from a buffer of its own, zeroed once it is encrypted. */
export function encryptText(
  key: Uint8Array,
  text: string,
  aad: string,
): ReturnType<typeof encrypt> {
  const plaintext = new TextEncoder().encode(text);
  try {
    return encrypt(key, plaintext, aad);
  } finally {
    wipeBuffer(plaintext);
  }
}
