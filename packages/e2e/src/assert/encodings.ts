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

function encodedForms(of: string, value: string): Encoding[] {
  const buf = Buffer.from(value, "utf8");
  return [
    ...withUpper(`raw${of}`, value),
    ...withUpper(`base64${of}`, buf.toString("base64")),
    ...withUpper(`base64url${of}`, buf.toString("base64url")),
    { label: `hex${of}`, needle: buf.toString("hex") },
    { label: `hexUpper${of}`, needle: buf.toString("hex").toUpperCase() },
    { label: `urlEncoded${of}`, needle: encodeURIComponent(value) },
  ];
}

/**
 * The value as a `query` injection sends it: by the serializer of `URLSearchParams`, which spells
 * a space and `! ' ( ) ~` otherwise than `encodeURIComponent` does.
 */
function queryEncoded(value: string): string {
  return new URLSearchParams({ v: value }).toString().slice("v=".length);
}

/**
 * What a writer makes of a value's line ends: CR LF for each LF that no CR precedes (a line-wise
 * writer on Windows), CR LF for every LF (a text-mode writer there), LF for CR LF.
 */
function lineEndForms(of: string, value: string): Encoding[] {
  if (!value.includes("\n")) return [];
  return [
    { label: `raw${of}CrLf`, needle: value.split(/\r?\n/).join("\r\n") },
    { label: `raw${of}EveryLfAsCrLf`, needle: value.split("\n").join("\r\n") },
    { label: `raw${of}CrLfAsLf`, needle: value.split("\r\n").join("\n") },
  ];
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
 *
 * The query form is sought of the value as it is sent, a final line end included.
 *
 * A value that holds a line end is also sought in its line-end spellings and,
 * where it ends with one, without it, in every other form: `.strip()` and a
 * shell's command substitution drop a final line end, and the encodings of
 * what is left are other bytes. They stand behind the value's own forms, so a
 * sighting of the value as stored keeps its label.
 */
export function encodingsOf(secret: string): Encoding[] {
  const end = /\r?\n$/.exec(secret)?.[0] ?? "";
  const trimmed = secret.slice(0, secret.length - end.length);
  const candidates: Encoding[] = [
    ...encodedForms("", secret),
    { label: "queryEncoded", needle: queryEncoded(secret) },
    ...lineEndForms("", secret),
    ...(end === "" || trimmed === ""
      ? []
      : [...encodedForms("NoFinalLineEnd", trimmed), ...lineEndForms("NoFinalLineEnd", trimmed)]),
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
