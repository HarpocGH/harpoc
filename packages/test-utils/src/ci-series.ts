/**
 * The CI series lines — the DPAPI protect / unprotect durations and the WMI
 * listing warm-up — reach the job log through `console.error` and are
 * harvested by grep. This helper keeps that line byte-identical and, on a
 * GitHub Actions runner, also appends it to the job's step summary
 * (`GITHUB_STEP_SUMMARY`) and to the series file the Windows legs upload as
 * an artifact (`HARPOC_SERIES_FILE`), marking it when the judged
 * sample crosses the standing trigger — so a fired trigger shows on the run's
 * summary page and in `gh run download`'s file without a harvest or a
 * browser. Off a runner, where the environment names neither file, nothing is
 * printed unless a caller hands a print channel, so a desk run's output stays
 * quiet. The rule: a DPAPI call over 60 s is discussed,
 * not before; a warm WMI listing over 60 s is recorded only; the
 * legs stay green either way. Durations and outcome texts only — never key
 * material, never a listing's rows.
 */
import { appendFileSync } from "node:fs";

/** The standing trigger: a judged sample over this many ms is marked: discussed for a DPAPI call, recorded only for the WMI warm-up. */
export const SERIES_TRIGGER_MS = 60_000;

export interface SeriesLineOptions {
  /** The sample the rule is judged on, in ms — the warm listing; the slowest DPAPI call. */
  judgedMs: number;
  /**
   * The step-summary file; defaults to `process.env.GITHUB_STEP_SUMMARY`, absent
   * off a runner. An explicit `""` is not a fallthrough: it suppresses the env
   * default and the write alike.
   */
  summaryPath?: string;
  /**
   * The series file the Windows legs upload as an artifact;
   * defaults to `process.env.HARPOC_SERIES_FILE`, set by `ci.yml`'s Windows
   * test step and named in `turbo.json`'s `test.env`; absent elsewhere.
   * An explicit `""` suppresses the env default and the write alike.
   */
  seriesPath?: string;
  /**
   * Where the line goes, always where one is passed; defaults to `console.error`
   * — the log the harvest greps — where `HARPOC_SERIES_FILE` or
   * `GITHUB_STEP_SUMMARY` is set and not empty, else to nothing.
   */
  print?: (line: string) => void;
}

export interface SeriesLineOutcome {
  /** True when `judgedMs` exceeds `SERIES_TRIGGER_MS`. */
  fired: boolean;
}

function sinkInEnvironment(): boolean {
  return [process.env["HARPOC_SERIES_FILE"], process.env["GITHUB_STEP_SUMMARY"]].some(
    (path) => path !== undefined && path !== "",
  );
}

/**
 * The line goes unchanged to the print channel, where there is one, and to each
 * configured sink, a fired trigger flagged in every place. Never throws: a sink
 * that cannot be written is reported on the print channel alone, so silently
 * where there is none, and the other sink is still written.
 */
export function recordSeriesLine(line: string, options: SeriesLineOptions): SeriesLineOutcome {
  const toLog = sinkInEnvironment();
  const print =
    options.print ??
    ((text: string): void => {
      if (toLog) console.error(text);
    });
  const fired = options.judgedMs > SERIES_TRIGGER_MS;
  const verdict = `(judged ${String(options.judgedMs)} ms > ${String(SERIES_TRIGGER_MS)} ms)`;
  print(line);
  if (fired) print(`[series] TRIGGER ${verdict}: ${line}`);
  const entry = fired ? `- :warning: **TRIGGER** ${verdict}: \`${line}\`\n` : `- \`${line}\`\n`;
  const sinks: ReadonlyArray<readonly [name: string, path: string | undefined]> = [
    ["summary", options.summaryPath ?? process.env["GITHUB_STEP_SUMMARY"]],
    ["series file", options.seriesPath ?? process.env["HARPOC_SERIES_FILE"]],
  ];
  for (const [name, path] of sinks) {
    if (path === undefined || path === "") continue;
    try {
      appendFileSync(path, entry);
    } catch (err) {
      print(`[series] ${name} write failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return { fired };
}
