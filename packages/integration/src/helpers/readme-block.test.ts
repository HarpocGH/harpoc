import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  asksPassword,
  commandWords,
  README_PATH,
  restoreBlock,
  runsUnlockKeyEnroll,
  unlockKeyBlock,
} from "./readme-block.js";

const ENROL =
  "sudo -u harpoc env HARPOC_SESSION_KEYSTORE=off harpoc --vault-dir /v unlock-key enroll --out /v/k";
const SEAL = "sudo deploy/linux/enroll-unlock-key.sh /v/k";
const LOCK = "sudo -u harpoc env HARPOC_SESSION_KEYSTORE=off harpoc --vault-dir /v lock";
const UNLOCK = "sudo -u harpoc env HARPOC_SESSION_KEYSTORE=off harpoc --vault-dir /v unlock";
const STOP = "sudo systemctl stop harpoc";
const MOVE = "sudo sh -c 'mv /v/a.db* /v/replaced/'";
const START = "sudo systemctl start harpoc";
const PARAGRAPH = "**The unlock key.** A daemon that must come back after a reboot …";
const RESTORE = "**Restore.** A copy opens by the password alone: …";
const NEXT = "**The memory session and token rotation.** …";

/** A README-shaped text: a heading, the paragraph, each block fenced as `bash`, the next paragraph. */
function readme(blocks: string[][], paragraph = PARAGRAPH): string {
  return [
    "## Deployment models",
    "",
    paragraph,
    "",
    ...blocks.flatMap((block) => ["```bash", ...block, "```", ""]),
    NEXT,
    "",
  ].join("\n");
}

describe("the README's unlock-key block, read by its words", () => {
  it("repo/README.md's block runs from the unlock-key enroll line to the lock line, with one enrol line, and commandWords splits every line of it", () => {
    const block = unlockKeyBlock(readFileSync(README_PATH, "utf8"));
    const words = block.map((line) => commandWords(line));
    expect(runsUnlockKeyEnroll(words[0] ?? [])).toBe(true);
    expect(words.filter((line) => runsUnlockKeyEnroll(line))).toHaveLength(1);
    expect(words.at(-1)?.at(-1)).toBe("lock");
  });

  it("returns the block's lines as they stand, blank lines dropped, whatever its last line, from LF and CRLF text, past a block of another language under the paragraph", () => {
    expect(unlockKeyBlock(readme([[ENROL, "", SEAL]]))).toEqual([ENROL, SEAL]);
    expect(unlockKeyBlock(readme([[ENROL, SEAL, LOCK]]).replace(/\n/g, "\r\n"))).toEqual([
      ENROL,
      SEAL,
      LOCK,
    ]);
    const other = ["```text", "# not a heading", "**not a paragraph**", "```", ""].join("\n");
    expect(
      unlockKeyBlock(readme([[ENROL, LOCK]]).replace("```bash", `${other}\n\`\`\`bash`)),
    ).toEqual([ENROL, LOCK]);
  });

  it("refuses a text without the block: no paragraph that opens **The unlock key.**, no bash block under it, none whose first line runs unlock-key enroll, or the block under the next paragraph or heading", () => {
    expect(() => unlockKeyBlock(readme([[ENROL, LOCK]], "**The unlock keys.** …"))).toThrow(
      /holds 0 paragraphs/,
    );
    expect(() => unlockKeyBlock(readme([]))).toThrow(/holds 0 fenced bash blocks/);
    expect(() => unlockKeyBlock(readme([[SEAL, ENROL, LOCK]]))).toThrow(
      /holds 0 fenced bash blocks/,
    );
    expect(() => unlockKeyBlock(readme([[ENROL, LOCK]]).replace("```bash", "```sh"))).toThrow(
      /holds 0 fenced bash blocks/,
    );
    for (const opener of ["**Elsewhere.** …", "### Elsewhere"]) {
      expect(() =>
        unlockKeyBlock(readme([[ENROL, LOCK]]).replace("```bash", `${opener}\n\n\`\`\`bash`)),
      ).toThrow(/holds 0 fenced bash blocks/);
    }
  });

  it("refuses a text with two such blocks under the paragraph, and one with two paragraphs that open **The unlock key.**", () => {
    expect(() =>
      unlockKeyBlock(
        readme([
          [ENROL, LOCK],
          [ENROL, SEAL, LOCK],
        ]),
      ),
    ).toThrow(/holds 2 fenced bash blocks/);
    const text = readme([[ENROL, LOCK]]);
    expect(() => unlockKeyBlock(`${text}\n${text}`)).toThrow(/holds 2 paragraphs/);
  });
});

describe("the README's Linux restore block, read by its words", () => {
  it("repo/README.md's block runs from the line that stops the daemon to the one that starts it, the lock between audit verify and the start, the unlock and the enrol line the two that ask for the password, and commandWords splits every line of it, the quoted command of sh -c one word", () => {
    const words = restoreBlock(readFileSync(README_PATH, "utf8")).map((line) => commandWords(line));
    expect(words[0]).toEqual(["sudo", "systemctl", "stop", "harpoc"]);
    expect(words.slice(-3).map((line) => line.slice(-2))).toEqual([
      ["audit", "verify"],
      ["/var/lib/harpoc", "lock"],
      ["start", "harpoc"],
    ]);
    expect(words.map((line) => asksPassword(line)).filter(Boolean)).toHaveLength(2);
    expect(words.filter((line) => runsUnlockKeyEnroll(line))).toHaveLength(1);
    expect(words.find((line) => line[1] === "sh")).toEqual([
      "sudo",
      "sh",
      "-c",
      "mv /var/lib/harpoc/default.vault.db* /var/lib/harpoc/replaced/",
    ]);
  });

  it("is read under **Restore.** alone, each reader past the other's block, and refused where that paragraph or a block that opens with systemctl stop is missing", () => {
    const text = `${readme([[ENROL, LOCK]])}\n${readme([[STOP, MOVE, START]], RESTORE)}`;
    expect(restoreBlock(text)).toEqual([STOP, MOVE, START]);
    expect(unlockKeyBlock(text)).toEqual([ENROL, LOCK]);
    expect(() => restoreBlock(readme([[STOP, START]]))).toThrow(/holds 0 paragraphs/);
    expect(() => restoreBlock(readme([[MOVE, STOP, START]], RESTORE))).toThrow(
      /holds 0 fenced bash blocks/,
    );
  });

  it("names the lines that ask for the master password, unlock and unlock-key enroll, and no other", () => {
    expect(
      [UNLOCK, ENROL, LOCK, SEAL, `${UNLOCK}-key status`].map((line) =>
        asksPassword(commandWords(line)),
      ),
    ).toEqual([true, true, false, false, false]);
  });
});

describe("a README command line split into its words, as a POSIX shell would split it", () => {
  it("splits at runs of spaces, the line trimmed, every word as it stands", () => {
    expect(commandWords(ENROL)).toEqual([
      "sudo",
      "-u",
      "harpoc",
      "env",
      "HARPOC_SESSION_KEYSTORE=off",
      "harpoc",
      "--vault-dir",
      "/v",
      "unlock-key",
      "enroll",
      "--out",
      "/v/k",
    ]);
    expect(commandWords("  sudo   systemctl daemon-reload ")).toEqual([
      "sudo",
      "systemctl",
      "daemon-reload",
    ]);
    expect(commandWords("run a_b.c/d=e:f@g+h,i-j")).toEqual(["run", "a_b.c/d=e:f@g+h,i-j"]);
  });

  it("takes a word in single quotes as one word, its text as it stands and without its quotes", () => {
    expect(commandWords(MOVE)).toEqual(["sudo", "sh", "-c", "mv /v/a.db* /v/replaced/"]);
    const literal = '$HOME `id` $(id) "x" a\\ b ; | & > # ~ {a,b} [c] ? !!\t%1';
    expect(commandWords(`echo '${literal}'   'b'  '' c `)).toEqual(["echo", literal, "b", "", "c"]);
  });

  it.each([
    ["a single quote that is not closed", "sudo echo 'a b"],
    ["a single quote inside a word", "sudo echo a'b c'"],
    ["text behind a closed single quote", "sudo echo 'a b'c"],
    ["two quoted texts in one word", "sudo echo 'a''b'"],
    ["a double quote", 'sudo echo "a b"'],
    ["an escape", "sudo echo a\\ b"],
    ["a parameter expansion", "sudo echo $HOME"],
    ["a command substitution", "sudo echo `id`"],
    ["a glob", "sudo rm /var/lib/harpoc/*"],
    ["a one-character glob", "ls a?"],
    ["a bracket glob", "ls [ab]"],
    ["a redirection", "sudo echo a >/etc/x"],
    ["a pipe", "sudo cat a | tee b"],
    ["a list", "sudo true; sudo false"],
    ["a background job", "sudo true &"],
    ["a subshell", "(sudo true)"],
    ["a comment", "sudo true # note"],
    ["a tilde", "ls ~/x"],
    ["a brace expansion", "ls {a,b}"],
    ["a history expansion", "sudo !!"],
    ["a job spec", "%1"],
    ["a tab", "sudo\ttrue"],
    ["nothing but spaces", "   "],
    ["an empty quoted word as its command", "'' true"],
    ["a leading assignment", "HARPOC_SESSION_KEYSTORE=off harpoc lock"],
  ])(
    "refuses a line with %s, which a shell would not split at its spaces and single quotes alone",
    (_what, line) => {
      expect(() => commandWords(line)).toThrow(/a README command line/);
    },
  );

  it("takes a word the shell would run itself where it is not the first word", () => {
    expect(commandWords("sudo systemctl enable --now harpoc")).toEqual([
      "sudo",
      "systemctl",
      "enable",
      "--now",
      "harpoc",
    ]);
  });

  it.each([
    ["cd", "cd deploy"],
    ["cd in single quotes", "'cd' deploy"],
    ["umask", "umask 077"],
    ["export", "export HARPOC_SESSION_KEYSTORE=off"],
    ["unset", "unset HARPOC_SESSION_KEYSTORE"],
    ["the dot built-in", ". deploy/linux/env.sh"],
    ["the colon built-in", ": nothing"],
    ["source", "source deploy/linux/env.sh"],
    ["exec", "exec sudo true"],
    ["eval", "eval sudo true"],
    ["set", "set -e"],
    ["alias", "alias harpoc=/usr/local/bin/harpoc"],
    ["read", "read PASSWORD"],
    ["time", "time sudo true"],
    ["if", "if sudo true"],
    ["while", "while sudo true"],
  ])("refuses a line that opens with %s, which the shell runs itself", (_what, line) => {
    expect(() => commandWords(line)).toThrow(/opens with a word the shell runs itself/);
  });
});
