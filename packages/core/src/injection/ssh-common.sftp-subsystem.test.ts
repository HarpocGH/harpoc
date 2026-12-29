import { describe, expect, it } from "vitest";
import { sshHardeningArgs, sshSftpSubsystemArgs } from "./ssh-common.js";

const KNOWN_HOSTS = {
  file: "/t/harpoc-ssh-x/known_hosts",
  globalFile: "/t/harpoc-ssh-x/global_known_hosts",
};
const IDENTITY = "/t/harpoc-ssh-id-x/identity.pub";

const BS = String.fromCharCode(92);
const SHARE = `${BS}${BS}srv${BS}share${BS}d`;

function onPlatform<T>(platform: NodeJS.Platform, run: () => T): T {
  const real = process.platform;
  Object.defineProperty(process, "platform", { value: platform, configurable: true });
  try {
    return run();
  } finally {
    Object.defineProperty(process, "platform", { value: real, configurable: true });
  }
}

describe("sshSftpSubsystemArgs", () => {
  it("the argv, letter for letter", () => {
    expect(sshSftpSubsystemArgs(KNOWN_HOSTS, IDENTITY, 15, false)).toEqual([
      "-F",
      "none",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      'UserKnownHostsFile="/t/harpoc-ssh-x/known_hosts"',
      "-o",
      'GlobalKnownHostsFile="/t/harpoc-ssh-x/global_known_hosts"',
      "-o",
      "IdentitiesOnly=yes",
      "-i",
      "/t/harpoc-ssh-id-x/identity.pub",
      "-o",
      "BatchMode=yes",
      "-o",
      "PasswordAuthentication=no",
      "-o",
      "ConnectTimeout=15",
      "-T",
      "-o",
      "LogLevel=ERROR",
      "-o",
      "RequestTTY=no",
      "-o",
      "EscapeChar=none",
      "-o",
      "ClearAllForwardings=yes",
      "-o",
      "ForwardAgent=no",
      "-o",
      "ForwardX11=no",
      "-o",
      "PermitLocalCommand=no",
    ]);
  });

  it("on win32 its two known-hosts values are written with forward slashes, the identity as it is", () => {
    const identity = `C:${BS}Users${BS}a b${BS}T${BS}harpoc-ssh-id-x${BS}identity.pub`;
    const argv = onPlatform("win32", () =>
      sshSftpSubsystemArgs(
        { file: `${SHARE}${BS}known_hosts`, globalFile: `${SHARE}${BS}global_known_hosts` },
        identity,
        15,
        false,
      ),
    );

    expect(argv.slice(0, 12)).toEqual([
      "-F",
      "none",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      'UserKnownHostsFile="//srv/share/d/known_hosts"',
      "-o",
      'GlobalKnownHostsFile="//srv/share/d/global_known_hosts"',
      "-o",
      "IdentitiesOnly=yes",
      "-i",
      identity,
    ]);
    expect(argv.slice(12)).toEqual(
      sshSftpSubsystemArgs(KNOWN_HOSTS, IDENTITY, 15, false).slice(12),
    );
  });

  it("off win32 its two known-hosts values are written as they are", () => {
    const argv = onPlatform("linux", () =>
      sshSftpSubsystemArgs(
        { file: `/t/a${BS}b/known_hosts`, globalFile: `/t/a${BS}b/global_known_hosts` },
        IDENTITY,
        15,
        false,
      ),
    );

    expect(argv.slice(4, 8)).toEqual([
      "-o",
      `UserKnownHostsFile="/t/a${BS}b/known_hosts"`,
      "-o",
      `GlobalKnownHostsFile="/t/a${BS}b/global_known_hosts"`,
    ]);
  });

  it("it shares its first 18 words with sshHardeningArgs", () => {
    const hardening = sshHardeningArgs(KNOWN_HOSTS, IDENTITY, 15, false);
    expect(hardening.length).toBe(18);
    expect(sshSftpSubsystemArgs(KNOWN_HOSTS, IDENTITY, 15, false).slice(0, 18)).toEqual(hardening);
  });

  it("no word of it is a password, a terminal or a forwarding switch on", () => {
    const argv = sshSftpSubsystemArgs(KNOWN_HOSTS, IDENTITY, 15, false);
    for (const word of [
      "PasswordAuthentication=yes",
      "RequestTTY=yes",
      "RequestTTY=force",
      "-t",
      "ForwardAgent=yes",
      "-A",
      "-X",
      "-Y",
    ]) {
      expect(argv.includes(word)).toBe(false);
    }
  });
});
