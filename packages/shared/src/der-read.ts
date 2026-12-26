const TAG_INTEGER = 0x02;
const TAG_BIT_STRING = 0x03;
const TAG_SEQUENCE = 0x30;
const TAG_ATTRIBUTES = 0xa0;
const LONG_TAG = 0x1f;
const LONG_LENGTH = 0x80;

/** One element's offsets in the bytes it was read from; `end` is the first byte behind it. */
export interface DerTlv {
  start: number;
  contentStart: number;
  end: number;
}

/**
 * The elements inside the one that starts at `start`, in order. `undefined` where an element does
 * not end inside its parent (truncated bytes), where `start` is no offset, and for two forms:
 * an indefinite length, which DER forbids (X.690 § 10.1), though OpenSSL reads one in a foreign
 * file and can write it back; and a tag number above 30, which no field laid out in RFC 5280 § 4.1
 * or RFC 2986 § 4 has, though an extension's or an attribute's value can.
 */
export function derChildren(der: Uint8Array, start: number): DerTlv[] | undefined {
  const parent = tlvAt(der, start, der.length);
  if (parent === undefined) return undefined;
  const children: DerTlv[] = [];
  for (let offset = parent.contentStart; offset < parent.end;) {
    const child = tlvAt(der, offset, parent.end);
    if (child === undefined) return undefined;
    children.push(child);
    offset = child.end;
  }
  return children;
}

/**
 * A PKCS#10 request's SubjectPublicKeyInfo (RFC 2986 § 4), a view of the request's bytes;
 * `undefined` for bytes that are no request. The request's signature is not verified. Three forms
 * that the RFC or DER does not allow are read, since OpenSSL takes each: a request without its
 * attributes, bytes behind the request, and a length in more octets than it needs.
 */
export function requestPublicKeyInfo(request: Uint8Array): Uint8Array | undefined {
  if (request[0] !== TAG_SEQUENCE) return undefined;
  const info = childrenTagged(request, 0, [TAG_SEQUENCE, TAG_SEQUENCE, TAG_BIT_STRING])?.[0];
  if (info === undefined) return undefined;
  const required = [TAG_INTEGER, TAG_SEQUENCE, TAG_SEQUENCE];
  const fields =
    childrenTagged(request, info.start, [...required, TAG_ATTRIBUTES]) ??
    childrenTagged(request, info.start, required);
  const keyInfo = fields?.[2];
  return keyInfo === undefined ? undefined : request.subarray(keyInfo.start, keyInfo.end);
}

/** {@link derChildren}, `undefined` too where the children's tags are not exactly `tags`. */
function childrenTagged(der: Uint8Array, start: number, tags: number[]): DerTlv[] | undefined {
  const children = derChildren(der, start);
  const matches =
    children?.length === tags.length && children.every((child, i) => der[child.start] === tags[i]);
  return matches ? children : undefined;
}

function tlvAt(der: Uint8Array, start: number, limit: number): DerTlv | undefined {
  if (!Number.isInteger(start) || start < 0) return undefined;
  const lengthStart = start + 2;
  if (lengthStart > limit) return undefined;
  const tag = der[start] as number;
  const first = der[start + 1] as number;
  if ((tag & LONG_TAG) === LONG_TAG || first === LONG_LENGTH) return undefined;
  const contentStart = first < LONG_LENGTH ? lengthStart : lengthStart + (first - LONG_LENGTH);
  if (contentStart > limit) return undefined;
  let length = first < LONG_LENGTH ? first : 0;
  for (let i = lengthStart; i < contentStart; i += 1) length = length * 256 + (der[i] as number);
  const end = contentStart + length;
  return end > limit ? undefined : { start, contentStart, end };
}
