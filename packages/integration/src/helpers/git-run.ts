import { execFile } from "node:child_process";

const GIT_TIMEOUT_MS = 30_000;

export function runGit(
  git: string,
  env: NodeJS.ProcessEnv,
  cwd: string,
  ...args: string[]
): Promise<string> {
  return new Promise((done, fail) => {
    execFile(
      git,
      args,
      { cwd, env, encoding: "utf8", timeout: GIT_TIMEOUT_MS },
      (err, stdout, stderr) => {
        if (err) fail(new Error(`git ${args.join(" ")}: ${err.message}\n${stderr}`));
        else done(stdout);
      },
    );
  });
}
