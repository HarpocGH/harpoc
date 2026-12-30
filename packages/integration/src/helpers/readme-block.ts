import { fileURLToPath } from "node:url";

/** `repo/README.md`, whose own blocks a row reads and runs. */
export const README_PATH = fileURLToPath(new URL("../../../../README.md", import.meta.url));

const UNLOCK_KEY_PARAGRAPH = "**The unlock key.**";
const RESTORE_PARAGRAPH = "**Restore.**";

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

type WordPair = readonly [string, string];

const ENROL: WordPair = ["unlock-key", "enroll"];
const STOP: WordPair = ["systemctl", "stop"];

function holdsPair(words: readonly string[], [first, second]: WordPair): boolean {
  return words.some((word, i) => word === first && words[i + 1] === second);
}

/** Whether a command's words run `unlock-key enroll`. */
export function runsUnlockKeyEnroll(words: readonly string[]): boolean {
  return holdsPair(words, ENROL);
}

export function asksPassword(words: readonly string[]): boolean {
  return words.includes("unlock") || runsUnlockKeyEnroll(words);
}

export function unlockKeyBlock(readme: string): string[] {
  return blockUnder(readme, UNLOCK_KEY_PARAGRAPH, ENROL);
}

export function restoreBlock(readme: string): string[] {
  return blockUnder(readme, RESTORE_PARAGRAPH, STOP);
}

/**
 * The command lines of a README block, found by its words: the fenced `bash` block whose first
 * line holds the two words of `opening` in turn, under the paragraph that opens with `paragraph`
 * (up to the next paragraph that opens in bold, or the next heading, outside a fence). Blank lines
 * are dropped; the lines are returned as they stand, so where the block ends is the caller's to
 * judge. A text with no such block, or with two, is refused, and so is one with no such paragraph,
 * or two.
 */
function blockUnder(readme: string, paragraph: string, opening: WordPair): string[] {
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
    } else if (line.startsWith(paragraph)) {
      paragraphs += 1;
      under = true;
    } else if (line.startsWith("**") || line.startsWith("#")) {
      under = false;
    }
  }
  if (paragraphs !== 1) {
    throw new Error(
      `the README holds ${String(paragraphs)} paragraphs that open ${paragraph}, where the block is read under exactly one`,
    );
  }
  const found = blocks
    .map((block) => block.filter((line) => line.trim() !== ""))
    .filter((block) => holdsPair((block[0] ?? "").trim().split(/\s+/), opening));
  if (found.length !== 1) {
    throw new Error(
      `the README's paragraph ${paragraph} holds ${String(found.length)} fenced bash blocks whose first line runs ${opening.join(" ")}, where exactly one is the block`,
    );
  }
  return found[0] as string[];
}

/**
 * A README command line split into its words at runs of spaces, the line trimmed, for a spawn
 * without a shell. Three checks make that spawn run what a POSIX shell would run: every word is
 * made of letters, digits and `_ . / = : @ + , -`, or stands whole in single quotes, whose text a
 * shell takes literally and hands on without them, so the shell would split the line at the spaces
 * outside those quotes alone (no other quote, escape, expansion, glob, redirection, operator,
 * comment, tilde or tab); the first word is no `NAME=value` assignment; and the first word is none
 * of `SHELL_WORDS`, which the shell runs itself and whose effect a spawn would not carry to the
 * next line (`cd`, `umask`, `export`, `.`, `time`, …). A line that fails one is refused, never
 * handed to a shell. What the program then does with its words is not judged, a shell the line
 * itself names (`sh -c '…'`) included.
 */
export function commandWords(line: string): [string, ...string[]] {
  const text = line.trim();
  const next = /(?:'([^']*)'|([A-Za-z0-9_./=:@+,-]+))(?: +|$)/y;
  const words: string[] = [];
  while (next.lastIndex < text.length) {
    const word = next.exec(text);
    if (word === null) {
      throw new Error(
        `a README command line holds a word a shell would read beyond its spaces and single quotes: ${JSON.stringify(line)}`,
      );
    }
    words.push(word[1] ?? (word[2] as string));
  }
  const [command, ...args] = words;
  if (command === undefined || command === "") {
    throw new Error(`a README command line holds no command: ${JSON.stringify(line)}`);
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
