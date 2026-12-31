export const MARKER = "[REDACTED]";

export interface CapForm {
  name: string;
  text: string;
  lineEnd?: true;
}

export interface CapCase {
  label: string;
  bytes: Buffer;
  text: string;
  redacted: boolean;
}

const TAIL = ",0123456789".repeat(4);

function escaped(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    out += `\\u${text.charCodeAt(i).toString(16).padStart(4, "0")}`;
  }
  return out;
}

function encodedForms(value: string, of: string): CapForm[] {
  const bytes = Buffer.from(value, "utf8");
  const hex = bytes.toString("hex");
  return [
    { name: `raw${of}`, text: value },
    { name: `base64${of}`, text: bytes.toString("base64") },
    { name: `base64url${of}`, text: bytes.toString("base64url") },
    { name: `hex${of}`, text: hex },
    { name: `upper-case hex${of}`, text: hex.toUpperCase() },
    { name: `percent${of}`, text: encodeURIComponent(value) },
  ];
}

function lineEndSpellings(value: string, of: string): CapForm[] {
  return [
    { name: `CR LF${of}`, text: value.split(/\r?\n/).join("\r\n") },
    { name: `every LF as CR LF${of}`, text: value.split("\n").join("\r\n") },
    { name: `CR LF as LF${of}`, text: value.split("\r\n").join("\n") },
  ];
}

export function capForms(value: string): CapForm[] {
  const forms = encodedForms(value, "");
  const percent = (forms[5] as CapForm).text;
  const query = new URLSearchParams([["", value]]).toString().slice(1);
  const end = /\r?\n$/.exec(value)?.[0] ?? "";
  const trimmed = value.slice(0, value.length - end.length);
  const of = " without the final line end";
  const seen = new Set(forms.map((form) => form.text));
  for (const form of [
    ...lineEndSpellings(value, ""),
    ...(end === "" || trimmed === ""
      ? []
      : [...encodedForms(trimmed, of), ...lineEndSpellings(trimmed, of)]),
  ]) {
    if (seen.has(form.text)) continue;
    seen.add(form.text);
    forms.push({ ...form, lineEnd: true });
  }
  const queryForms = seen.has(query)
    ? []
    : [
        { name: "query", text: query },
        { name: "\\uXXXX of the query form", text: escaped(query) },
      ];
  return [
    ...forms,
    { name: "\\uXXXX", text: escaped(value) },
    { name: "\\uXXXX of the percent form", text: escaped(percent) },
    ...queryForms,
  ];
}

/**
 * The capture's contract, written without the product's steps so a row can hold the product
 * against it: a form that begins in front of the cap reads as one marker, the text behind it
 * is returned only up to the cap, and nothing follows a form that crosses the cap.
 */
export function capCases(form: CapForm, cap: number): CapCase[] {
  const length = Buffer.byteLength(form.text, "utf8");
  const cases: CapCase[] = [];
  for (let start = Math.max(0, cap - length - 2); start <= cap + 2; start++) {
    const pad = ".".repeat(start);
    const end = start + length;
    const text =
      end <= cap
        ? pad + MARKER + TAIL.slice(0, cap - end)
        : start < cap
          ? pad + MARKER
          : ".".repeat(cap);
    cases.push({
      label: `${form.name} form at byte ${String(start)}`,
      bytes: Buffer.from(pad + form.text + TAIL, "utf8"),
      text,
      redacted: start < cap,
    });
  }
  return cases;
}

export interface LineCase {
  label: string;
  start: number;
  line: string;
  text: string;
}

/**
 * The contract of a line cut behind its redaction, as `capCases` writes the capture's: `form`
 * stands at each character offset from two before the last one that leaves it whole in front
 * of `cut` to two behind `cut`; the line reads redacted, and of that its first `cut`
 * characters, ended behind the marker where the cut would fall inside it.
 */
export function lineCases(form: CapForm, head: string, cut: number): LineCase[] {
  const cases: LineCase[] = [];
  for (let start = cut - form.text.length - 2; start <= cut + 2; start++) {
    const pad = head + ".".repeat(start - head.length);
    const end = start < cut && start + MARKER.length > cut ? start + MARKER.length : cut;
    cases.push({
      label: `${form.name} form at character ${String(start)}`,
      start,
      line: pad + form.text + TAIL,
      text: (pad + MARKER + TAIL).slice(0, end),
    });
  }
  return cases;
}

export function chunked(bytes: Buffer, size: number): Buffer[] {
  if (size === 0) return [bytes];
  const chunks: Buffer[] = [];
  for (let at = 0; at < bytes.length; at += size) chunks.push(bytes.subarray(at, at + size));
  return chunks;
}
