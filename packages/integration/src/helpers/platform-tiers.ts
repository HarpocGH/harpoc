/**
 * CI guard against silent platform-suite skips.
 *
 * A CI leg that provisions a real platform tier (keychain, secret-service,
 * keyring, isolation, fs-isolation) exports HARPOC_REQUIRE_PLATFORM_TESTS
 * naming it: a failing availability probe is then a FAILURE, not a skip — a
 * regressed provisioning step (missing package, lost keyring possession, dead
 * D-Bus, re-tightened AppArmor) must not silently drop real-path coverage to
 * zero while every leg stays green. Local dev (var unset) keeps
 * attempt-and-skip.
 *
 * A tier is named on a leg only where the platform is EXPECTED to deliver it;
 * membership is per-leg in `.github/workflows/ci.yml`, not global:
 *
 *  - `keychain` — macOS only.
 *  - `secret-service`, `keyring` — Linux only.
 *  - `isolation` (network isolation) — Linux (`unshare -rn`, or `bwrap
 *    --unshare-net` as the second tier) and macOS (`sandbox-exec`).
 *  - `fs-isolation` (filesystem isolation) — macOS (`sandbox-exec`
 *    deny-write) and Linux: ubuntu-24.04 ships util-linux 2.39, whose
 *    `setpriv` has no `--landlock-*` options, so the leg installs bubblewrap
 *    and the tier is delivered by `bwrap --ro-bind / /`. The list only
 *    decides whether a failed probe is fatal; the live probe gates the
 *    enforcement describe.
 *  - `ssh-live` — every leg; it covers git as well: every
 *    leg that exports it ships git, so the integration git suites —
 *    `git-context`, `git-fetch`, `git-hooks`, `git-ls-remote`,
 *    `network-isolation`, `egress-proxy`, `egress-proxy-connect` — fail
 *    instead of skipping where no supported git resolves.
 *  - `two-uid` — Linux (the ubuntu legs and the dev container): the users
 *    named by HARPOC_TWO_UID_VAULT_USER / HARPOC_TWO_UID_AGENT_USER exist and
 *    `sudo -n -u` runs the built CLI as each (`two-identity.test.ts`); a
 *    supported git resolves, the agent runs it and `sudo -n -u root` passes
 *    (`git-repository-owner.test.ts`).
 *  - `job-wrapper` — Windows: `harpoc-job.exe` compiles and passes its probe
 *    run (`resolveJobWrapper`), so core's rows that assert `tree_kill: "job"`
 *    (`sftp-render.live`, `spawn-captured.job`) fail instead of skipping.
 *  - `systemd-creds` — Linux with systemd as PID 1 (the ubuntu legs; the dev
 *    container has none): `systemd-creds` of systemd 254 or later, passwordless
 *    `sudo -n` and the vault user of `two-uid` — the host-key credential round
 *    trip through `systemd-run` and the built CLI under a transient unit
 *    (`systemd-credential.test.ts`); where systemd is installed, also
 *    `systemd-analyze verify` of the unit (`deploy-unit.test.ts`).
 *  - `system-localhost` — macOS and Linux (the ubuntu legs): no probe; the tier alone
 *    lets core's `url-validator.localhost-system` row run, which reads the image's own
 *    answer for the name `localhost`.
 *  - `openssh-pq` — one ubuntu leg (`openssh: pq` in the matrix) and the dev container:
 *    HARPOC_OPENSSH_PQ_DIR names the prefix of the OpenSSH that the dev container's
 *    Dockerfile builds from pinned source, against whose `sshd` and client core's
 *    `openssh-pq.live` suite runs the ssh uses with the hybrid key exchange and key type.
 */
export function tierRequired(tier: string): boolean {
  return (process.env["HARPOC_REQUIRE_PLATFORM_TESTS"] ?? "")
    .split(",")
    .map((t) => t.trim())
    .includes(tier);
}

export function assertTierAvailable(tier: string, available: boolean, probeError?: unknown): void {
  if (!available && tierRequired(tier)) {
    throw new Error(
      `HARPOC_REQUIRE_PLATFORM_TESTS demands the "${tier}" tier but its probe failed` +
        (probeError ? `: ${String(probeError)}` : ""),
    );
  }
}
