/**
 * Whether this run demands a platform tier: `HARPOC_REQUIRE_PLATFORM_TESTS` holds a
 * comma-separated list of tier names, and a suite whose tier is listed fails instead of
 * skipping when its probe finds the facility absent (a regressed
 * provisioning step must not drop real-path coverage to zero while the leg stays green).
 * Local runs leave the variable unset and skip.
 *
 * The `ssh-live` tier covers the ssh, sftp and git clients: every leg that exports it
 * (all three CI legs) ships git too, so git's suites are guarded under it —
 * `git-injector.spawn.test.ts` beside `ssh-live-auth.test.ts` and `sftp-injector.spawn.test.ts`.
 * The `job-wrapper` tier (the Windows legs) covers the win32 job wrapper: where `resolveJobWrapper`
 * yields none, the rows that assert `tree_kill: "job"` in `sftp-render.live.test.ts` and
 * `spawn-captured.job.test.ts` fail instead of skipping.
 * The `system-localhost` tier (the macOS and Linux legs) has no probe: `url-validator.localhost-system.test.ts`
 * reads the system's own answer for the name `localhost`, which a developer's hosts file may set off
 * loopback, so it runs only where the tier is listed.
 * The `openssh-pq` tier (one ubuntu leg and the dev container) covers `openssh-pq.live.test.ts`:
 * the OpenSSH built from pinned source must stand where HARPOC_OPENSSH_PQ_DIR points.
 * Core's own copy of integration's `tierRequired` (`platform-tiers.ts`): core does not
 * depend on integration.
 */
export function tierRequired(tier: string): boolean {
  return (process.env["HARPOC_REQUIRE_PLATFORM_TESTS"] ?? "")
    .split(",")
    .map((t) => t.trim())
    .includes(tier);
}
