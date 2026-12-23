#!/usr/bin/env node
import { inNodeRange, loadRefusal, rangeWarning } from "./node-range.js";

// The `harpoc` binary only; the library entry is `lib.ts`. This file and
// `node-range.ts` are read before anything can be refused, so both keep to
// syntax a node far below the range parses, and `tsc` lowers none.
const lastResort = (): void => {
  process.stderr.write("Fatal: the process failed unexpectedly\n");
  process.exit(1);
};
process.on("unhandledRejection", lastResort);
process.on("uncaughtException", lastResort);
const inRange = inNodeRange(process.versions.node);
// A load that never settles leaves node nothing to wait for, and it ends with this code.
process.exitCode = 1;
import("./main.js").then(
  ({ run }) => {
    // `run` installs its own two: with both pairs in place these words would
    // print first and hide a `VaultError`'s message.
    process.off("unhandledRejection", lastResort);
    process.off("uncaughtException", lastResort);
    if (!inRange) process.stderr.write(rangeWarning(process.version));
    process.exitCode = undefined;
    run();
  },
  () => {
    process.stderr.write(
      inRange ? "Fatal: the program could not be loaded\n" : loadRefusal(process.version),
    );
    process.exit(1);
  },
);

export {};
