// A wrong "skip" is a green run of ci.yml that tested nothing, so every doubt answers
// "run": a failed git, a failed API, anything thrown (docs/reference/ci.md).
import { execFile } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";

const FOLDER = ".github/releases/";
// A checkout on Windows refuses some names (`a:b.md`) and keeps one of two that differ in case alone.
const NOTES = /^v\d+(?:\.\d+)*(?:-[0-9a-z.]+)?\.md$/;
// GitHub lists a skipped matrix job too, once, by its unexpanded name, which begins the same.
const SUITES = "build-and-test (";
const COMMIT = /^[0-9a-f]{40}$/;
const NO_COMMIT = "0".repeat(40);
// The name goes into the request's path, where `..` or a `?` would ask for something else.
const REPOSITORY = /^(?!\.{1,2}\/)[\w.-]+\/(?!\.{1,2}$)[\w.-]+$/;
const GIT_TIMEOUT_MS = 60_000;
const API_TIMEOUT_MS = 20_000;

const found = {
  reason: "event",
  detail: undefined,
  before: undefined,
  after: undefined,
  files: undefined,
  run: undefined,
};

function testing(reason, detail) {
  found.reason = reason;
  found.detail = detail;
}

// git needs no token, and neither does what git starts: the API's one header gets it.
const { GITHUB_TOKEN: token, ...withoutToken } = process.env;

function ended(err) {
  if (typeof err.code === "number") return `exit ${err.code}`;
  if (err.killed) return "deadline";
  return typeof err.syscall === "string" ? "not started" : "no exit code";
}

function git(...args) {
  return new Promise((resolve) => {
    try {
      execFile(
        "git",
        // A replace ref in the checkout can put another commit, and so another tree, in a commit's place.
        ["--no-replace-objects", ...args],
        {
          shell: false,
          windowsHide: true,
          // One character a byte: the folder's name is then tested against the path's bytes.
          encoding: "latin1",
          timeout: GIT_TIMEOUT_MS,
          env: { ...withoutToken, GIT_TERMINAL_PROMPT: "0" },
        },
        (err, stdout) =>
          resolve(err === null ? { ok: true, stdout } : { ok: false, ended: ended(err) }),
      );
    } catch {
      resolve({ ok: false, ended: "not started" });
    }
  });
}

const isCommit = (value) => typeof value === "string" && COMMIT.test(value);

async function ask(path) {
  testing("api", "the API's status: none");
  const { GITHUB_API_URL: api, GITHUB_REPOSITORY: repository } = process.env;
  if (!token || !REPOSITORY.test(repository ?? "")) return undefined;
  const response = await fetch(`${api}/repos/${repository}/actions/${path}`, {
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "User-Agent": "notes-only.mjs",
    },
    // A redirect is no answer, and the token is for the one address.
    redirect: "error",
    signal: AbortSignal.timeout(API_TIMEOUT_MS),
  });
  found.detail = `the API's status: ${response.status}`;
  if (response.status !== 200) return undefined;
  return JSON.parse(await response.text());
}

async function notesAloneOnGreenParent() {
  testing("event");
  if (process.env.GITHUB_EVENT_NAME !== "push") return false;

  // A `skip` here would turn a red first attempt green with no suite run again.
  testing("attempt");
  if (process.env.GITHUB_RUN_ATTEMPT !== "1") return false;

  testing("no-before");
  const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
  if (isCommit(event.before)) found.before = event.before;
  if (isCommit(event.after)) found.after = event.after;
  const { before, after } = found;
  if (before === undefined || after === undefined || before === NO_COMMIT) return false;

  testing("fetch");
  if (!(await git("cat-file", "-e", `${before}^{commit}`)).ok) {
    const fetched = await git("fetch", "--no-tags", "--depth=1", "origin", before);
    if (!fetched.ok) {
      found.detail = `git fetch: ${fetched.ended}`;
      return false;
    }
  }

  testing("diff");
  // `diff.renames`, `diff.relative` and a submodule's `ignore`, the last one in the tree's own
  // `.gitmodules`, each take a changed path off the list unless the command says otherwise.
  const diff = await git(
    "diff",
    "--no-renames",
    "--name-only",
    "-z",
    "--no-relative",
    "--ignore-submodules=none",
    before,
    after,
  );
  if (!diff.ok) {
    found.detail = `git diff: ${diff.ended}`;
    return false;
  }

  testing("empty");
  found.files = diff.stdout.split("\0").filter((path) => path !== "");
  if (found.files.length === 0) return false;

  testing("outside");
  const isNotes = (path) => path.startsWith(FOLDER) && NOTES.test(path.slice(FOLDER.length));
  if (!found.files.every(isNotes)) return false;

  const runs = (
    await ask(`workflows/ci.yml/runs?head_sha=${before}&event=push&status=completed&per_page=100`)
  )?.workflow_runs;
  if (!Array.isArray(runs)) return false;

  testing("parent");
  const parent = runs.find(
    (run) =>
      run?.head_sha === before &&
      run.event === "push" &&
      run.status === "completed" &&
      run.conclusion === "success" &&
      Number.isSafeInteger(run.id),
  );
  if (parent === undefined) return false;
  found.run = parent.id;

  // Resting on a run that skipped the suites itself hands one wrong `skip` on to every next push.
  const jobs = (await ask(`runs/${parent.id}/jobs?per_page=100`))?.jobs;
  if (!Array.isArray(jobs)) return false;

  testing("chain");
  const legs = jobs.filter((job) => typeof job?.name === "string" && job.name.startsWith(SUITES));
  return (
    legs.length > 0 &&
    legs.every((job) => job.status === "completed" && job.conclusion === "success")
  );
}

// A path is the pusher's text, and the runner reads a line of stdout that begins with `::` as a
// command: every path stays inside one line that begins with the script's own tag.
const shown = (path) =>
  JSON.stringify(path).replace(
    /[^\x20-\x7e]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );

const { GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary } = process.env;
if (!output) {
  console.error("[notes-only] GITHUB_OUTPUT is not set: nothing decided");
  process.exitCode = 1;
} else {
  let suites = "run";
  try {
    if (await notesAloneOnGreenParent()) {
      suites = "skip";
      found.reason = "notes-only";
    }
  } catch {
    // What was thrown is not printed: a header value or an answer's text can hold the token.
    // `found.reason` stays the one that was being tested.
  }
  try {
    const lines = [
      `suites=${suites}: ${found.reason}`,
      ...(found.detail === undefined ? [] : [found.detail]),
      `before: ${found.before ?? "none"}`,
      `after: ${found.after ?? "none"}`,
      `changed files: ${found.files === undefined ? "not compared" : String(found.files.length)}`,
      ...(found.files ?? []).map((path) => `  ${shown(path)}`),
      `parent's run: ${found.run ?? "none"}`,
    ];
    const report = lines.map((line) => `[notes-only] ${line}\n`).join("");
    process.stdout.write(report);
    if (summary) {
      try {
        appendFileSync(summary, `\`\`\`text\n${report}\`\`\`\n`);
      } catch {
        // The summary is a copy of what stdout already holds: its loss is no doubt about the answer.
        console.error("[notes-only] the summary could not be written");
      }
    }
    // Last, so that `skip` is written only once nothing else is left to fail.
    appendFileSync(output, `suites=${suites}\n`);
  } catch {
    console.error("[notes-only] the answer could not be written");
    process.exitCode = 1;
  }
}
