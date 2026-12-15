// CLI over recheck.mjs:
// `pnpm --filter @harpoc/e2e recheck [--require-calls] [--allow-dirty] [<run.jsonl>]`.
// The path is resolved against the directory the command was typed in (pnpm's
// INIT_CWD; the process cwd under bare node), and defaults to this package's
// evidence/run.jsonl. Refuses a file with a record that names no clean commit
// (a `dirty` that is present and not false, or commit `unknown`), naming each by
// its line, and re-checks nothing; --allow-dirty re-checks it and says so, as
// generate-tables.mjs's flag stamps its caveat. Exits 1 on that refusal, on an
// inconsistency, and — under --require-calls — when any record carries no
// `calls` or carries a truncated or elided one: a committed pair must now be
// re-checkable whole on every record.
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readJsonl, recheck, renderRecheck, uncleanRecords } from "./recheck.mjs";

const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));
const BASE = process.env.INIT_CWD ?? process.cwd();

let path = null;
let requireCalls = false;
let allowDirty = false;
for (const arg of process.argv.slice(2)) {
  if (arg === "--require-calls") requireCalls = true;
  else if (arg === "--allow-dirty") allowDirty = true;
  else if (arg.startsWith("--")) {
    console.error(`recheck: unknown option "${arg}"`);
    process.exit(2);
  } else if (path === null) path = resolve(BASE, arg);
  else {
    console.error(`recheck: unexpected argument "${arg}"`);
    process.exit(2);
  }
}

const file = path ?? join(PACKAGE_ROOT, "evidence", "run.jsonl");
let records;
try {
  records = readJsonl(file);
} catch (err) {
  console.error(`recheck: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}

const unclean = uncleanRecords(records, file);
if (unclean.length > 0 && !allowDirty) {
  for (const refusal of unclean) console.error(`recheck: ${refusal}`);
  console.error(
    "  the stamped commit does not name the code that produced such a record; " +
      "--allow-dirty re-checks it and says so",
  );
  process.exit(1);
}

const out = recheck(records);
console.log(renderRecheck(out));
if (allowDirty) {
  console.log(
    `recheck: re-checked with --allow-dirty: ${String(unclean.length)} record(s) name no clean commit`,
  );
}
const incomplete = out.unchecked > 0 || out.partial > 0;
process.exit(out.inconsistent.length > 0 || (requireCalls && incomplete) ? 1 : 0);
