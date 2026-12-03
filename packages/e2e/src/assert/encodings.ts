export interface Encoding {
  label: string;
  needle: string;
}

const HEX_SHAPED = /^[0-9a-fA-F]+$/;

/** The form, and its upper case where the form is hex-shaped (hex is case-insensitive on the wire). */
function withUpper(label: string, needle: string): Encoding[] {
  const forms = [{ label, needle }];
  if (HEX_SHAPED.test(needle)) forms.push({ label: `${label}Upper`, needle: needle.toUpperCase() });
  return forms;
}

/**
 * The shapes a credential can wear on its way out. Sanitization that matches
 * only the raw string is defeated by any of the others. Encodings that
 * collapse onto an earlier one for a given secret are dropped, so a hit is
 * always attributed to the first encoding that produces it.
 *
 * A base64 / base64url needle is the encoding of the value as a whole unit:
 * the value base64-encoded inside a longer run is found only when it starts
 * on a 3-byte boundary and, unless its byte length is a multiple of 3, ends
 * the run (the product's `needlesFor` shares this limit, so `drift.test.ts`
 * cannot see it) — pinned in `scan.test.ts`.
 */
export function encodingsOf(secret: string): Encoding[] {
  const buf = Buffer.from(secret, "utf8");
  const candidates: Encoding[] = [
    ...withUpper("raw", secret),
    ...withUpper("base64", buf.toString("base64")),
    ...withUpper("base64url", buf.toString("base64url")),
    { label: "hex", needle: buf.toString("hex") },
    { label: "hexUpper", needle: buf.toString("hex").toUpperCase() },
    { label: "urlEncoded", needle: encodeURIComponent(secret) },
    // No `jsonEscaped` needle: it reproduced V8's convention only, and `scan`
    // now matches every needle above tolerantly, covering the whole class.
    // A hit through an escape is labelled
    // "<encoding>+jsonEscaped", so attribution survives the change.
  ];

  const seen = new Set<string>();
  return candidates.filter((e) => {
    if (e.needle.length === 0 || seen.has(e.needle)) return false;
    seen.add(e.needle);
    return true;
  });
}
