import { describe, expect, it } from "vitest";
import {
  needlesFor,
  redactSpans,
  redactValues,
  spansOf,
  type Needles,
} from "./output-sanitizer.js";
import {
  RESIDUALS,
  TABLE,
  permutations,
  queryForm,
  randomCases,
} from "./__fixtures__/redact-cases.js";
import {
  referenceFold,
  referenceMatchAt,
  referenceNeedles,
  referencePositions,
} from "./__fixtures__/redact-reference.js";

const R = "[REDACTED]";
const MASK = "";
const MODEL_LIMIT = 6000;
const CASES = [
  ...TABLE,
  ...randomCases(20261126, 4000),
  ...randomCases(20261223, 4000, { lineEnds: true }),
  ...randomCases(20261224, 3000, { completions: true }),
  ...randomCases(20261231, 3000, { queryForms: true }),
  ...randomCases(20261232, 3000, { queryForms: true, lineEnds: true }),
  ...randomCases(20261233, 3000, { queryForms: true, completions: true }),
];

interface Applied {
  out: string;
  rounds: number;
  removed: Uint8Array;
  origins: number[];
}

/** `once` applied to its own output while `more` allows and it finds a span, with the positions of `text` removed. */
function follow(
  text: string,
  once: (current: string) => ReturnType<typeof redactSpans>,
  more: (current: string, round: number) => boolean,
): Applied {
  const removed = new Uint8Array(text.length);
  let origins = Array.from({ length: text.length }, (_, i) => i);
  let current = text;
  let round = 0;
  for (; more(current, round); round++) {
    const spans = once(current);
    if (spans.length === 0) break;
    const next: number[] = [];
    let out = "";
    let cursor = 0;
    for (let i = 0; i < spans.length; i += 2) {
      const start = spans[i] as number;
      const end = spans[i + 1] as number;
      for (let p = cursor; p < start; p++) next.push(origins[p] as number);
      for (let p = start; p < end; p++) {
        const origin = origins[p] as number;
        if (origin >= 0) removed[origin] = 1;
      }
      for (let k = 0; k < R.length; k++) next.push(-1);
      out += current.slice(cursor, start) + R;
      cursor = end;
    }
    for (let p = cursor; p < current.length; p++) next.push(origins[p] as number);
    current = out + current.slice(cursor);
    origins = next;
  }
  return { out: current, rounds: round, removed, origins };
}

/** What `redactValues` removes of `text`: the spans of `redactSpans`, written here and held against its output. */
function redaction(text: string, values: readonly string[]): Applied {
  const applied = follow(
    text,
    (current) => redactSpans(current, values),
    (_current, round) => round === 0,
  );
  if (applied.out !== redactValues(text, values)) {
    throw new Error("the spans do not give redactValues' output");
  }
  return applied;
}

/** A value that a marker can complete: it holds the marker, ends with a piece of its start or begins with a piece of its end. */
function completable(value: string): boolean {
  if (value.includes(R)) return true;
  for (let n = 1; n < R.length && n < value.length; n++) {
    if (value.endsWith(R.slice(0, n)) || value.startsWith(R.slice(R.length - n))) return true;
  }
  return false;
}

/**
 * The pass of a part of each value's needles: one application, and for a list with a value that
 * a marker completes as many further ones as there are values, and one.
 */
function passOf(
  text: string,
  values: readonly string[],
  part: (needles: Needles) => Needles,
): Applied {
  const distinct = [...new Set(values)].filter((value) => value.length > 0);
  const parts = distinct.map((value) => part(needlesFor(value)));
  const further = distinct.some(completable) ? distinct.length + 1 : 0;
  return follow(
    text,
    (current) => spansOf(current, parts),
    (_current, round) => round <= further,
  );
}

const formsAlone = (text: string, values: readonly string[]): Applied =>
  passOf(text, values, ({ forms }) => ({ forms, lineEnds: [], query: [] }));

const withoutQuery = (text: string, values: readonly string[]): Applied =>
  passOf(text, values, (needles) => ({ ...needles, query: [] }));

function inputMarkers(text: string): Uint8Array {
  const inside = new Uint8Array(text.length);
  for (let i = text.indexOf(R); i !== -1; i = text.indexOf(R, i + R.length)) {
    inside.fill(1, i, i + R.length);
  }
  return inside;
}

const label = (text: string, values: readonly string[]): string => JSON.stringify({ text, values });

describe("redactValues against the old fold", () => {
  it("the table", () => {
    for (const row of TABLE) expect(redactValues(row.text, row.values), row.name).toBe(row.expect);
    for (const row of RESIDUALS) {
      expect(redactValues(row.text, row.values), row.name).toBe(row.expect);
    }
  });

  it("no form of the text that the old function removes survives", () => {
    const violations: string[] = [];
    let checked = 0;
    let unmodelled = 0;
    for (const { text, values } of CASES) {
      const applied = redaction(text, values);
      const inMarker = inputMarkers(text);
      for (const order of permutations(values)) {
        const old = referenceFold(text, order);
        if (old.length > MODEL_LIMIT) continue;
        const model = referencePositions(text, order);
        if (model.output !== old) {
          unmodelled++;
          continue;
        }
        checked++;
        for (const p of model.removed) {
          if (model.throughMarker.has(p) || model.throughReserialization.has(p)) continue;
          if (inMarker[p] === 1 || applied.removed[p] === 1) continue;
          violations.push(`${label(text, order)} at ${p}`);
        }
      }
    }

    expect(unmodelled).toBe(0);
    expect(checked).toBeGreaterThan(10_000);
    expect(violations.length, violations.slice(0, 5).join("\n")).toBe(0);
  }, 120_000);

  it("the spans of all its applications, written once, read as the applications written in turn", () => {
    const differ: string[] = [];
    let turned = 0;
    let several = 0;
    for (const { text, values } of CASES) {
      const united =
        values.some(completable) &&
        values.some((value) => value.includes("\n") || needlesFor(value).query.length > 0);
      if (united) continue;
      turned++;
      const inTurn = passOf(text, values, (needles) => needles);
      if (inTurn.rounds > 1) several++;
      if (redactValues(text, values) !== inTurn.out) differ.push(label(text, values));
    }

    expect(turned).toBeGreaterThan(5000);
    expect(several).toBeGreaterThan(50);
    expect(differ.length, differ.slice(0, 5).join("\n")).toBe(0);
  });

  it("nothing that the pass of the forms alone removes survives, through all its applications", () => {
    const lost: string[] = [];
    let lined = 0;
    let completed = 0;
    for (const { text, values } of CASES) {
      if (!values.some((value) => value.includes("\n"))) continue;
      lined++;
      if (values.some(completable)) completed++;
      const { removed } = redaction(text, values);
      const alone = formsAlone(text, values).removed;
      for (let p = 0; p < text.length; p++) {
        if (alone[p] === 1 && removed[p] !== 1) lost.push(`${label(text, values)} at ${p}`);
      }
    }

    expect(lined).toBeGreaterThan(4000);
    expect(completed).toBeGreaterThan(1000);
    expect(lost.length, lost.slice(0, 5).join("\n")).toBe(0);
  });

  it("nothing that the pass without the query form removes survives, through all its applications", () => {
    const lost: string[] = [];
    let apart = 0;
    let written = 0;
    for (const { text, values } of CASES) {
      const query = values.flatMap((value) => needlesFor(value).query);
      if (query.length === 0) continue;
      apart++;
      if (query.some((form) => text.includes(form))) written++;
      const { removed } = redaction(text, values);
      const without = withoutQuery(text, values).removed;
      for (let p = 0; p < text.length; p++) {
        if (without[p] === 1 && removed[p] !== 1) lost.push(`${label(text, values)} at ${p}`);
      }
    }

    expect(apart).toBeGreaterThan(5000);
    expect(written).toBeGreaterThan(2000);
    expect(lost.length, lost.slice(0, 5).join("\n")).toBe(0);
  });

  it("no marker is cut, no occurrence stays", () => {
    const cut: string[] = [];
    const left: string[] = [];
    for (const { text, values } of CASES) {
      const { out, removed, origins } = redaction(text, values);

      let run = 0;
      for (let i = 0; i <= origins.length; i++) {
        if (origins[i] === -1) {
          run++;
          continue;
        }
        if (run % R.length !== 0) cut.push(label(text, values));
        run = 0;
      }
      const written = origins.filter((origin) => origin === -1).length / R.length;
      if (out.split(R).length - 1 < written) cut.push(label(text, values));
      for (let i = text.indexOf(R); i !== -1; i = text.indexOf(R, i + R.length)) {
        const covered = removed.subarray(i, i + R.length).reduce((a, b) => a + b, 0);
        if (covered !== 0 && covered !== R.length) cut.push(label(text, values));
      }

      const tolerant = text.includes("\\");
      for (const needle of values.flatMap((value) => [
        ...referenceNeedles(value),
        queryForm(value),
      ])) {
        for (let i = 0; i < text.length; i++) {
          const ends = [
            text.startsWith(needle, i) ? i + needle.length : -1,
            tolerant ? referenceMatchAt(text, i, needle) : -1,
          ];
          for (const end of ends) {
            if (end === -1) continue;
            const marker = text.lastIndexOf(R, i);
            if (marker !== -1 && marker + R.length >= end) continue;
            for (let p = i; p < end; p++) {
              if (removed[p] !== 1) left.push(`${label(text, values)} at ${p}`);
            }
          }
        }
      }
    }

    expect(cut.length, cut.slice(0, 5).join("\n")).toBe(0);
    expect(left.length, left.slice(0, 5).join("\n")).toBe(0);
  });

  it("the old function changes nothing in the new output", () => {
    const changed: string[] = [];
    for (const { text, values } of CASES) {
      const masked = redactValues(text, values).split(R).join(MASK);
      for (const order of permutations(values)) {
        if (referenceFold(masked, order) !== masked) changed.push(label(text, order));
      }
    }

    expect(changed.length, changed.slice(0, 5).join("\n")).toBe(0);
  });
});
