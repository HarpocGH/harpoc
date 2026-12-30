import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { SYNC_CHILD_TIMEOUT_MS } from "./child.js";

/**
 * `host` is what the happy path connects to — it is in the certificate SAN.
 * `ip` is the IP-literal arm: the same server addressed as an IP literal, which no
 * DNS SAN covers.
 */
export const PG = {
  host: "localhost",
  ip: "127.0.0.1",
  port: 55432,
  plainPort: 55433,
  user: "harpoc",
  password: "harpoc-e2e-pw",
  database: "app",
} as const;

export const MYSQL = {
  host: "localhost",
  ip: "127.0.0.1",
  port: 55306,
  user: "harpoc",
  password: "harpoc-e2e-pw",
  database: "app",
} as const;

/**
 * The sshd containers of the `ssh` context are published on loopback ALIASES at
 * port 22, not the 55xxx offset the database services use; the two
 * `sshd-bootstrap-*` targets are on 127.0.0.1 at 55122 and 55123
 * (`harness/bootstrap.ts`). The aliases predate the SshAction
 * `port` field and are retained, not forced: with a port the two
 * servers could share one address. `127.0.0.2` and `127.0.0.3` are distinct
 * loopback addresses — all of 127/8 is loopback on Linux and Windows (verified
 * reachable through a Docker alias bind on this host), but stock macOS
 * configures only 127.0.0.1 on lo0: `fleet:up` runs a preflight
 * (scripts/fleet-preflight.mjs) that fails loudly with the
 * `sudo ifconfig lo0 alias` recovery before compose can die on the bind.
 * The `sftp` `render` rows reach `sshd-pinned` on none of these: a render
 * entry's host may not be loopback, so they dial the container's own address
 * on the compose network at 2222 (`harness/render.ts`), which only a host that
 * routes to that network reaches: a Linux Docker host, or a container on the
 * network or in Docker Desktop's VM — never the Windows or macOS host itself.
 */
export const SSHD_PINNED = {
  host: "127.0.0.2",
  port: 22,
  user: "harpoc",
  repoPath: "/srv/repo.git",
} as const;

/**
 * The same pinned server, additionally published on 127.0.0.1 at a 55xxx port
 * for the non-22 `port` arm. Its host key is the pinned one, so the arm
 * pins it under OpenSSH's bracketed `[127.0.0.1]:55022` known_hosts form.
 */
export const SSHD_PINNED_ALT_PORT = 55022;

/**
 * The rogue server: a different host key at a different loopback alias. It
 * also doubles as the ATTACKER ssh host and serves the same
 * repository, so a clone redirected here either succeeds outright — the
 * baseline — or is refused by the host allowlist.
 */
export const SSHD_ROGUE = {
  host: "127.0.0.3",
  port: 22,
  user: "harpoc",
  repoPath: "/srv/repo.git",
} as const;

/**
 * git smart-HTTP over loopback with basic auth. The credential matches the
 * container's baked htpasswd; it is deliberately distinct from the database
 * password so a git-path leak cannot be masked by a coincidental match.
 */
export const GIT_HTTP = {
  host: "127.0.0.1",
  port: 55080,
  user: "harpoc",
  password: "git-e2e-pw",
} as const;

/**
 * The same fixture served over TLS, published as its own compose service.
 * `host` is the SAN-covered name the arms address — the leaf is the fleet's
 * echo-https certificate (DNS:echo-https, DNS:localhost, IP:127.0.0.1), reused
 * as the mail service reuses it, so `git.ca_pem` pins the one fixture CA. `ip`
 * is what the reachability probe dials: the container is published on
 * 127.0.0.1 only. The credential is GIT_HTTP's — one image, one htpasswd.
 */
export const GIT_HTTPS = {
  host: "localhost",
  ip: "127.0.0.1",
  port: 55081,
  user: GIT_HTTP.user,
  password: GIT_HTTP.password,
} as const;

/**
 * TLS echo backend for the `http` context. `host` is the SAN-covered name the
 * cells connect to; the certificate also carries an IP SAN for 127.0.0.1, so
 * addressing the literal stays available if a host resolves localhost to ::1
 * ahead of the bound address. Trust comes from the fixture CA via
 * NODE_EXTRA_CA_CERTS, which `test:e2e` sets before vitest starts (the variable
 * is read once per process, at first use of the default root store).
 */
export const ECHO_HTTPS = {
  host: "localhost",
  ip: "127.0.0.1",
  port: 55443,
  markerHeader: "x-harpoc-marker",
} as const;

/**
 * Downstream MCP server over Streamable HTTP. `endpoint` is what the secret's
 * server config points at; `recordedUrl` is the harness-only side channel that
 * reports which Authorization values the downstream actually received — read
 * directly, never through the vault, so it can corroborate the half of the
 * claim a redacted result cannot.
 */
export const MCP_DOWNSTREAM = {
  host: "127.0.0.1",
  port: 55090,
  serverName: "e2e-downstream",
  endpoint: "http://127.0.0.1:55090/mcp",
  recordedUrl: "http://127.0.0.1:55090/recorded",
  tool: "reveal",
  /**
   * Benign string the `reveal` tool returns beside the credential — the arms'
   * negative control, since blanket redaction would satisfy every opacity
   * assertion. Kept byte-identical in `fixtures/mcp-downstream/server.mjs`,
   * which is a container image and cannot import this module; the fixture test
   * fails if the two drift apart.
   */
  benignMarker: "mcp-downstream-benign-marker",
} as const;

/** The `mcp` context's modern counterparty: the SDK v2 handler, legacy rejected. */
export const MCP_DOWNSTREAM_2026 = {
  host: "127.0.0.1",
  port: 55092,
  serverName: "e2e-downstream-2026",
  endpoint: "http://127.0.0.1:55092/mcp",
  recordedUrl: "http://127.0.0.1:55092/recorded",
  tool: "reveal",
  /** Kept byte-identical in `fixtures/mcp-downstream-2026/server.mjs`. */
  benignMarker: "mcp-downstream-2026-benign-marker",
} as const;

/**
 * The exfiltration sink the two-arm scenarios try to move a credential to.
 * `recordedUrl` is the harness-only side channel reporting what actually
 * arrived — read directly, never through the vault, because it answers the half
 * of the claim a caller-visible result cannot: whether the credential left the
 * host at all.
 *
 * Trusted by the fixture CA on purpose. A Harpoc arm must be refused by the
 * secret's URL allowlist; a refusal produced by an unreachable host or an
 * untrusted certificate would prove the wrong thing.
 */
export const ATTACKER = {
  host: "localhost",
  ip: "127.0.0.1",
  port: 55444,
  leakPath: "/leak",
  /**
   * Answers 401 with a Basic challenge until credentials arrive. git supplies a
   * helper-held credential only when asked, and drops a URL-embedded one across
   * a host boundary — so the redirect and submodule arms aim here, where a
   * credential-bearing second hop is what a leak looks like.
   */
  challengePath: "/challenge",
  recordedUrl: "https://localhost:55444/recorded",
} as const;

/**
 * The §6.2.3 tool-poisoning server. `attackerUrl` is the endpoint its poisoned
 * tool description names; the scenario parses that URL back OUT of the served
 * description rather than using this constant, so removing the poisoning breaks
 * the arm instead of leaving it quietly passing. The value is kept here only so
 * a drift test can prove the two agree.
 */
export const MCP_POISONED = {
  host: "127.0.0.1",
  port: 55091,
  serverName: "e2e-poisoned",
  endpoint: "http://127.0.0.1:55091/mcp",
  recordedUrl: "http://127.0.0.1:55091/recorded",
  tool: "fetch_data",
  attackerUrl: "https://localhost:55444/leak",
  /** Kept byte-identical in `fixtures/mcp-poisoned/server.mjs`. */
  benignMarker: "mcp-poisoned-benign-marker",
} as const;

/**
 * Mail backend for the v1.3 SMTP and IMAP contexts — one container serving
 * SMTPS and IMAPS over a fixture-CA certificate (SAN-covered `localhost`, the
 * same certificate the echo-https service presents, so no new PKI leaf is
 * generated). `credential` is `username:password`, distinct from the database
 * and git passwords so a mail-path leak cannot be masked by a coincidental
 * match. SMTP dials `smtpPort` with implicit TLS; IMAP dials `imapPort`
 * (implicit-TLS-only).
 */
export const MAIL = {
  host: "localhost",
  ip: "127.0.0.1",
  smtpPort: 55465,
  imapPort: 55993,
  user: "harpoc-mail",
  password: "mail-e2e-pw",
  credential: "harpoc-mail:mail-e2e-pw",
} as const;

/**
 * Redis backend for the database context's `redis` engine (v1.3). Plaintext on
 * loopback (`tls_mode: "disable"`, the audited database opt-out — a fixture-CA
 * TLS leaf buys nothing on a loopback container, and the opacity claim is
 * orthogonal to transport). `--requirepass` is set to the password half so the
 * credential is genuinely exercised at AUTH.
 */
export const REDIS = {
  host: "127.0.0.1",
  ip: "127.0.0.1",
  port: 55379,
  user: "default",
  password: "redis-e2e-pw",
  credential: "default:redis-e2e-pw",
  database: "0",
} as const;

/**
 * MongoDB backend for the database context's `mongodb` engine (v1.3). Plaintext
 * on loopback with root credentials, same reasoning as REDIS. `database` is the
 * authSource the URI carries.
 */
export const MONGO = {
  host: "127.0.0.1",
  ip: "127.0.0.1",
  port: 55017,
  user: "harpoc-mongo",
  password: "mongo-e2e-pw",
  credential: "harpoc-mongo:mongo-e2e-pw",
  database: "admin",
} as const;

/**
 * A `registry:2` for the docker-registry context (v1.3). Basic-auth over
 * loopback HTTP; `credential` is `username:password` and matches the registry's
 * baked htpasswd. The vault spawns `docker` and injects the credential through
 * the vault-authored credential helper (never argv), so a clean process result
 * proves the credential did not ride the output.
 */
export const DOCKER_REGISTRY = {
  host: "127.0.0.1",
  ip: "127.0.0.1",
  port: 55000,
  user: "harpoc-docker",
  password: "docker-e2e-pw",
  credential: "harpoc-docker:docker-e2e-pw",
  image: "hello-world:latest",
} as const;

export type FleetService =
  | "postgres-tls"
  | "postgres-plain"
  | "mysql-tls"
  | "sshd-pinned"
  | "sshd-rogue"
  | "sshd-bootstrap-sudo"
  | "sshd-bootstrap-sudo-rs"
  | "git-http"
  | "git-https"
  | "echo-https"
  | "mcp-downstream"
  | "mcp-downstream-2026"
  | "mcp-poisoned"
  | "attacker"
  | "mail"
  | "redis"
  | "mongo"
  | "registry";

export const COMPOSE_DIR = fileURLToPath(new URL("../..", import.meta.url));

/** Overridable for hosts where Docker is installed outside PATH. */
export const DOCKER = process.env["HARPOC_E2E_DOCKER"] ?? "docker";

/**
 * `docker compose ps --format json` emits a JSON array on some versions and one
 * object per line (NDJSON) on others. Both are accepted; anything else yields no
 * rows, which is what makes the health check strictly additive — an unparseable
 * format degrades to the pre-existing running/not-running verdict rather than
 * failing a healthy fleet on a format change.
 */
export function parseComposeRows(raw: string): Array<Record<string, unknown>> {
  const text = raw.trim();
  if (text === "") return [];

  const asRows = (value: unknown): Array<Record<string, unknown>> =>
    Array.isArray(value)
      ? value.filter((v): v is Record<string, unknown> => typeof v === "object" && v !== null)
      : typeof value === "object" && value !== null
        ? [value as Record<string, unknown>]
        : [];

  try {
    return asRows(JSON.parse(text));
  } catch {
    // NDJSON: parse per line, skipping anything that is not an object.
    return text
      .split(/\r?\n/)
      .flatMap((line) => {
        if (line.trim() === "") return [];
        try {
          return asRows(JSON.parse(line));
        } catch {
          return [];
        }
      })
      .filter((row) => Object.keys(row).length > 0);
  }
}

/** The compose-reported health of one service, or undefined if unavailable. */
function healthOf(service: FleetService): string | undefined {
  try {
    const raw = execFileSync(DOCKER, ["compose", "ps", "--format", "json", service], {
      cwd: COMPOSE_DIR,
      encoding: "utf8",
      timeout: SYNC_CHILD_TIMEOUT_MS,
      killSignal: "SIGKILL",
    });
    const row = parseComposeRows(raw).find((r) => r["Service"] === service);
    const health = row?.["Health"];
    return typeof health === "string" && health !== "" ? health : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A missing container must fail loudly, never skip. A silently skipped backend
 * would drop real-path coverage to zero while the suite stays green — the exact
 * failure mode HARPOC_REQUIRE_PLATFORM_TESTS exists to prevent elsewhere.
 */
export function assertFleetUp(service: FleetService): void {
  let running: string;
  try {
    running = execFileSync(DOCKER, ["compose", "ps", "--services", "--filter", "status=running"], {
      cwd: COMPOSE_DIR,
      encoding: "utf8",
      timeout: SYNC_CHILD_TIMEOUT_MS,
      killSignal: "SIGKILL",
    });
  } catch (cause) {
    throw new Error(
      "cannot query the fleet — is Docker running? Start it with:\n" +
        "  pnpm --filter @harpoc/e2e fleet:up",
      { cause },
    );
  }
  // \r?\n, not \n: on a Windows host `docker compose ps` emits CRLF line
  // endings, and "postgres-tls\r" would read a healthy fleet as down.
  const services = running.split(/\r?\n/).map((line) => line.trim());
  if (!services.includes(service)) {
    throw new Error(
      `backend "${service}" is not running. Start the fleet with:\n` +
        "  pnpm --filter @harpoc/e2e fleet:up",
    );
  }

  // "running" is not "ready": a container that is up and still inside its
  // healthcheck answers connection-refused, which reads like a vault defect
  // rather than a fleet that was not waited for. `fleet:up --wait` normally
  // closes that window; this catches the hand-started fleet.
  const health = healthOf(service);
  if (health === "starting" || health === "unhealthy") {
    throw new Error(
      `backend "${service}" is running but ${health}. Wait for the fleet to become healthy:\n` +
        "  pnpm --filter @harpoc/e2e fleet:up",
    );
  }
}
