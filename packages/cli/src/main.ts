import { buildProgram } from "./program.js";
import { fatalText } from "./utils/output.js";

function lastResort(err: unknown): void {
  process.stderr.write(`Fatal: ${fatalText(err)}\n`);
  process.exit(1);
}

export function run(): void {
  process.on("unhandledRejection", lastResort);
  process.on("uncaughtException", lastResort);

  buildProgram().parse();
}
