// Renders the Chapter 6 tables from a committed evidence run.
//
//   node scripts/generate-tables.mjs [records.jsonl] [--out <dir>]
//                                    [--allow-dirty] [--allow-divergence]
//                                    [--allow-multi-commit]
//
// Defaults to this package's own evidence/run.jsonl and preregistration.json.
// Point it at a file in docs/e2e/evidence/ to regenerate the tables for a run
// that is already committed — which is the normal case, since the thesis cites
// the committed pair rather than whatever the working tree last produced.
//
// Output goes to packages/e2e/out/tables/ (git-ignored) unless
// HARPOC_E2E_TABLES_DIR says otherwise; the generated .tex is committed to
// docs/thesis/generated/, per the placement principle (code here, artifacts
// there) and the HARPOC_BENCH_RESULTS_DIR precedent. No code assumes the docs
// repository sits beside this one.
//
// The generator REFUSES to emit from a compromised record set: a record that
// names no clean commit, an outcome that diverged from its pre-registration, an
// expectation that never ran, records of several commits, or a record that fits
// no table or stands twice. Each has an opt-out flag but a record that fits no
// table or stands twice, and using one stamps the caveat into the provenance
// block so it travels with the artifact instead of living in someone's memory.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  checkGates,
  classify,
  readJsonl,
  renderMatrixTable,
  renderProvenance,
  renderScenarioTable,
} from "./tables.mjs";

const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

function parseArgs(argv) {
  const options = { allowDirty: false, allowDivergence: false, allowMultiCommit: false };
  let records = null;
  let out = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--allow-dirty") options.allowDirty = true;
    else if (arg === "--allow-divergence") options.allowDivergence = true;
    else if (arg === "--allow-multi-commit") options.allowMultiCommit = true;
    else if (arg === "--out") out = argv[++i];
    else if (arg.startsWith("--")) {
      console.error(`generate-tables: unknown option "${arg}"`);
      process.exit(2);
    } else if (records === null) records = arg;
    else {
      console.error(`generate-tables: unexpected argument "${arg}"`);
      process.exit(2);
    }
  }
  return { records, out, options };
}

const { records: recordsArg, out: outArg, options } = parseArgs(process.argv.slice(2));

const recordsPath = recordsArg ?? join(PACKAGE_ROOT, "evidence", "run.jsonl");
const expectationsPath = join(PACKAGE_ROOT, "preregistration.json");
const outDir = outArg ?? process.env.HARPOC_E2E_TABLES_DIR ?? join(PACKAGE_ROOT, "out", "tables");

let records;
let expectations;
try {
  records = readJsonl(recordsPath);
  expectations = JSON.parse(readFileSync(expectationsPath, "utf8"));
} catch (err) {
  console.error(`generate-tables: ${err instanceof Error ? err.message : String(err)}`);
  console.error("  a run writes evidence/run.jsonl:  pnpm --filter @harpoc/e2e test:e2e");
  process.exit(1);
}

const problems = checkGates(records, expectations, options);
if (problems.length > 0) {
  console.error(
    `generate-tables: refusing to render from ${String(records.length)} record(s) in ${recordsPath}`,
  );
  for (const problem of problems) console.error(`  - ${problem}`);
  console.error(
    "  a table rendered from a compromised record set undoes what pre-registration and the\n" +
      "  commit stamp buy; --allow-dirty / --allow-divergence / --allow-multi-commit stamp\n" +
      "  the caveat instead",
  );
  process.exit(1);
}

const { paired, matrix, transport, other } = classify(records);
mkdirSync(outDir, { recursive: true });
const written = [
  ["scenario-table.tex", renderScenarioTable(paired, expectations)],
  ["matrix-table.tex", renderMatrixTable(matrix, transport)],
  ["provenance.tex", renderProvenance(records, expectations, options)],
];
for (const [name, content] of written) {
  writeFileSync(join(outDir, name), content, "utf8");
}

console.log(`generate-tables: ${String(records.length)} record(s) from ${recordsPath}`);
console.log(
  `  ${String(paired.length)} paired rows, ${String(matrix.length)} matrix cells, ` +
    `${String(transport.length)} transport-coverage cells, ${String(other.length)} excluded`,
);
for (const [name] of written) console.log(`  wrote ${join(outDir, name)}`);
