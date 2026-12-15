import { fileURLToPath } from "node:url";

/** `repo/README.md`, whose own blocks a row reads and runs. */
export const README_PATH = fileURLToPath(new URL("../../../../README.md", import.meta.url));

const UNLOCK_KEY_PARAGRAPH = "**The unlock key.**";

const WORD = /^[A-Za-z0-9_./=:@+,-]+$/;

/**
 * Words a shell does not hand a program as its first word: the reserved words (POSIX's and
 * bash's), the POSIX special built-ins, and the built-ins that read or change the shell's own
 * state, POSIX's intrinsic utilities but `kill` (which /usr/bin/kill runs alike) and bash's.
 */
const SHELL_WORDS = new Set([
  ...["case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in", "then", "until"],
  ...["while", "select", "function", "time", "coproc"],
  ...[".", ":", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return"],
  ...["set", "shift", "times", "trap", "unset"],
  ...["alias", "bg", "cd", "command", "fc", "fg", "getopts", "hash", "jobs", "read", "type"],
  ...["ulimit", "umask", "unalias", "wait"],
  ...["bind", "builtin", "caller", "compgen", "complete", "declare", "dirs", "disown", "enable"],
  ...["help", "history", "let", "local", "logout", "mapfile", "popd", "pushd", "readarray"],
  ...["shopt", "source", "suspend", "typeset"],
]);

/** Whether a command's words run `unlock-key enroll`. */
export function runsUnlockKeyEnroll(words: readonly string[]): boolean {
  return words.some((word, i) => word === "unlock-key" && words[i + 1] === "enroll");
}

/**
 * The command lines of the README's unlock-key block, found by its words: the fenced `bash`
 * block whose first line runs `unlock-key enroll`, under the paragraph that opens
 * `**The unlock key.**` (up to the next paragraph that opens in bold, or the next heading,
 * outside a fence). Blank lines are dropped; the lines are returned as they stand, so where the
 * block ends is the caller's to judge. A text with no such block, or with two, is refused, and so
 * is one with no such paragraph, or two.
 */
export function unlockKeyBlock(readme: string): string[] {
  let paragraphs = 0;
  let under = false;
  let fence: { lines: string[]; bash: boolean } | undefined;
  const blocks: string[][] = [];
  for (const line of readme.split(/\r?\n/)) {
    if (fence !== undefined) {
      if (line.trimEnd() === "```") {
        if (fence.bash && under) blocks.push(fence.lines);
        fence = undefined;
      } else {
        fence.lines.push(line);
      }
    } else if (line.startsWith("```")) {
      fence = { lines: [], bash: line.trimEnd() === "```bash" };
    } else if (line.startsWith(UNLOCK_KEY_PARAGRAPH)) {
      paragraphs += 1;
      under = true;
    } else if (line.startsWith("**") || line.startsWith("#")) {
      under = false;
    }
  }
  if (paragraphs !== 1) {
    throw new Error(
      `the README holds ${String(paragraphs)} paragraphs that open ${UNLOCK_KEY_PARAGRAPH}, where the block is read under exactly one`,
    );
  }
  const found = blocks
    .map((block) => block.filter((line) => line.trim() !== ""))
    .filter((block) => runsUnlockKeyEnroll((block[0] ?? "").trim().split(/\s+/)));
  if (found.length !== 1) {
    throw new Error(
      `the README's paragraph ${UNLOCK_KEY_PARAGRAPH} holds ${String(found.length)} fenced bash blocks whose first line runs unlock-key enroll, where exactly one is the block`,
    );
  }
  return found[0] as string[];
}

/**
 * A README command line split into its words at runs of spaces, the line trimmed, for a spawn
 * without a shell. Three checks make that spawn run what a POSIX shell would run: every word is
 * made of letters, digits and `_ . / = : @ + , -`, so the shell would split the line at its
 * spaces alone (no quote, escape, expansion, glob, redirection, operator, comment, tilde or tab);
 * the first word is no `NAME=value` assignment; and the first word is none of `SHELL_WORDS`, which
 * the shell runs itself and whose effect a spawn would not carry to the next line (`cd`, `umask`,
 * `export`, `.`, `time`, …). A line that fails one is refused, never handed to a shell. What the
 * program then does with its words is not judged.
 */
export function commandWords(line: string): [string, ...string[]] {
  const [command, ...args] = line.trim().split(/ +/);
  if (command === undefined || command === "") {
    throw new Error(`a README command line holds no command: ${JSON.stringify(line)}`);
  }
  if (![command, ...args].every((word) => WORD.test(word))) {
    throw new Error(
      `a README command line holds a word a shell would read beyond its spaces: ${JSON.stringify(line)}`,
    );
  }
  if (command.includes("=")) {
    throw new Error(`a README command line opens with an assignment: ${JSON.stringify(line)}`);
  }
  if (SHELL_WORDS.has(command)) {
    throw new Error(
      `a README command line opens with a word the shell runs itself: ${JSON.stringify(line)}`,
    );
  }
  return [command, ...args];
}
