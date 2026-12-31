#!/usr/bin/env node
import { loadCodeOf } from "./load-code.js";
import { nodeRefusal } from "./node-range.js";

// The `harpoc-mcp` binary only; the library entry is `lib.ts`. This file,
// `node-range.ts` and `load-code.ts` are read before anything can be refused, so
// all three keep to syntax a node far below the range parses, and `tsc` lowers none.
const script = process.argv[1];
const isDirectRun =
  script !== undefined &&
  (script.endsWith("/mcp-server/dist/index.js") ||
    script.endsWith("\\mcp-server\\dist\\index.js") ||
    script.endsWith("harpoc-mcp"));
if (isDirectRun) {
  const refusal = nodeRefusal(process.versions.node, process.versions.openssl);
  if (refusal !== null) {
    process.stderr.write(refusal);
    process.exit(1);
  }
  const lastResort = (): void => {
    process.stderr.write("Fatal: the process failed unexpectedly\n");
    process.exit(1);
  };
  process.on("unhandledRejection", lastResort);
  process.on("uncaughtException", lastResort);
  // A load that never settles leaves node nothing to wait for, and it ends with this code. It is
  // never reset: the engine's load in `main()` can hang the same way, and every end of the
  // program names its own code.
  process.exitCode = 1;
  import("./main.js").then(
    ({ run }) => {
      // `run` installs its own two: with both pairs in place these words would
      // print first and hide a `VaultError`'s message.
      process.off("unhandledRejection", lastResort);
      process.off("uncaughtException", lastResort);
      run();
    },
    (err: unknown) => {
      const code = loadCodeOf(err);
      const named = code === undefined ? "" : ` (${code})`;
      process.stderr.write(`Fatal: the program could not be loaded${named}\n`);
      process.exit(1);
    },
  );
}

export {};
