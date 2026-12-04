import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe } from "vitest";
import { describeRuntimeDependencyConfinement } from "@harpoc/test-utils";

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Every command of the program loads without the egress proxy: `server start`
 * imports `@harpoc/egress-proxy`, and the `--proxy-pass-connect` parser that
 * reads its grammar, only when the option it serves is given.
 */
describe("cli", () => {
  describeRuntimeDependencyConfinement({
    entryUrl: pathToFileURL(resolve(pkgRoot, "dist", "program.js")).href,
    cwd: pkgRoot,
    forbidden: ["@harpoc/egress-proxy"],
    control: "@harpoc/egress-proxy",
  });
});
