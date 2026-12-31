import type {
  AccessPolicy,
  Agent,
  AgentPolicy,
  Permission,
  SetAgentPermissionsResult,
} from "@harpoc/shared";
import { useState } from "preact/hooks";
import type { ApiClient, SecretInfo } from "../api/client";
import { secretPath } from "../api/client";
import { decodeJwtClaims } from "../auth/jwt-claims";
import { getToken } from "../auth/token-store";
import { StatusChip } from "../components/status-chip";
import { TableScroll } from "../components/table-scroll";
import { useAsync } from "../hooks";
import { useHashRoute } from "../router";
import { timeText } from "../time";

/**
 * The grantable permissions, in the order a cell writes them. `create` is
 * deliberately absent: it is never grantable per secret — token scope alone
 * governs it, and the engine refuses it with `INVALID_INPUT`.
 */
const GRANTABLE: Permission[] = ["list", "read", "use", "rotate", "revoke", "admin"];

type GrantMap = Map<string, Map<string, AgentPolicy>>;

/**
 * Per-secret access rows by handle. `null` is "the caller was refused this
 * column", which is not the same answer as an empty list and must not read as
 * one.
 */
type HolderMap = Map<string, AccessPolicy[] | null>;

interface Matrix {
  agents: Agent[];
  secrets: SecretInfo[];
  grants: GrantMap;
  holders: HolderMap;
}

interface EditorTarget {
  agent: Agent;
  secret: SecretInfo;
}

/**
 * The `?secret=` column preselect. `URLSearchParams` already decodes, so the
 * value arrives as the scheme-less `project/name` path `secretPath` yields —
 * decoding it a second time would corrupt a name carrying a percent sign.
 */
function preselectedSecret(route: string): string | null {
  const query = route.indexOf("?");
  if (query === -1) return null;
  return new URLSearchParams(route.slice(query + 1)).get("secret");
}

/** The columns on screen: the `?secret=` preselect if there is one, else the filter. */
function columnSecrets(
  secrets: SecretInfo[],
  preselect: string | null,
  filter: string,
): SecretInfo[] {
  return secrets.filter((s) => {
    if (preselect !== null) return secretPath(s.handle) === preselect;
    if (filter === "") return true;
    return s.name.includes(filter) || (s.project?.includes(filter) ?? false);
  });
}

/**
 * An agent's grant on a secret only while unexpired — the header's rule
 * (`principalHolders`), applied to the agent's own row.
 */
function liveGrant(grant: AgentPolicy | undefined, now: number): AgentPolicy | undefined {
  if (grant === undefined) return undefined;
  return grant.expires_at === null || grant.expires_at > now ? grant : undefined;
}

/**
 * The command that lifts a refusal on a secret. Every token caller needs a
 * grant of its own on every secret it touches — an agent- or tool-type admin
 * token included — and only the trusted local CLI path or a user-type admin
 * token can write the first one. The principal is read off the session's
 * own bearer; every verified token carries the `principal_type` claim, so the
 * `agent` fallback below covers only an un-decodable bearer, where web-ui's
 * local decode yields no claims at all.
 */
function grantCommand(handle: string): string {
  const held = getToken();
  const claims = held === null ? null : decodeJwtClaims(held);
  const principalType = claims?.principal_type ?? "agent";
  const principalId = claims?.sub ?? "<sub>";
  return `harpoc policy grant ${handle} --principal-type ${principalType} --principal-id ${principalId} --permissions admin`;
}

/** The refusal code a wire error carries, whatever shape it arrived in. */
function errorCode(err: unknown): string | null {
  if (typeof err !== "object" || err === null) return null;
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" ? code : null;
}

/**
 * Epoch ms → the local-time string a `datetime-local` input takes; "" where it
 * takes none: no `Date` holds the local time, which the offset can push past a
 * valid `ms`, or its year is past 9999, which ISO text writes with a sign.
 */
function toLocalInput(ms: number): string {
  const local = new Date(ms - new Date(ms).getTimezoneOffset() * 60_000);
  if (Number.isNaN(local.getTime()) || local.getUTCFullYear() > 9999) return "";
  return local.toISOString().slice(0, 16);
}

/**
 * One matrix cell. The gating flip is predicted here and confirmed before the
 * `PUT` — advisory only: the response's `gated_before`/`gated_after` is the
 * truth, and the page states it afterwards.
 */
function CellEditor({
  api,
  agent,
  secret,
  current,
  stored,
  secretGated,
  onlyHolder,
  hintsGrant,
  onClose,
  onSaved,
}: {
  api: ApiClient;
  agent: Agent;
  secret: SecretInfo;
  current: AgentPolicy | undefined;
  /**
   * Whether a row is stored for this cell at all, expired or not — `current`
   * is the live grant. A stored row that has expired is cleared by the same
   * PUT that clears a live one.
   */
  stored: boolean;
  secretGated: boolean;
  onlyHolder: boolean;
  /**
   * Whether a refusal carrying this code is the missing-grant one the hint
   * remedies. Owned by the page: `SECRET_NOT_FOUND` is the concealed form of
   * the same refusal on a secret the page is still listing, and the plain
   * 404 of a secret that has since gone.
   */
  hintsGrant: (code: string | null) => boolean;
  onClose: () => void;
  onSaved: (result: SetAgentPermissionsResult, predicted: boolean) => void;
}) {
  const [selected, setSelected] = useState<Permission[]>(current?.permissions ?? []);
  // Kept from the opening on: a reload, or the grant running out, takes
  // `current` away under the open editor, and a Save would then drop the expiry.
  const [storedExpiry] = useState(current?.expires_at ?? null);
  // `null` until the field is touched: the field holds minutes, so only a value
  // somebody typed may stand in for the stored one.
  const [typedExpiry, setTypedExpiry] = useState<string | null>(null);
  const shownExpiry = storedExpiry === null ? "" : toLocalInput(storedExpiry);
  const blankOverStored = storedExpiry !== null && (typedExpiry ?? shownExpiry) === "";
  const [pending, setPending] = useState<{
    permissions: Permission[];
    expiresAt: number | undefined;
    message: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [denied, setDenied] = useState(false);
  const [busy, setBusy] = useState(false);

  const toggle = (permission: Permission): void =>
    setSelected((prev) =>
      prev.includes(permission)
        ? prev.filter((p) => p !== permission)
        : GRANTABLE.filter((p) => p === permission || prev.includes(p)),
    );

  const write = (
    permissions: Permission[],
    expiresAt: number | undefined,
    predicted: boolean,
  ): void => {
    setBusy(true);
    setError(null);
    setDenied(false);
    api.setAgentPermissions(agent.name, secret.handle, { permissions, expires_at: expiresAt }).then(
      (result) => {
        setBusy(false);
        onSaved(result, predicted);
      },
      (err: unknown) => {
        setError(err instanceof Error ? err.message : String(err));
        setDenied(hintsGrant(errorCode(err)));
        setPending(null);
        setBusy(false);
      },
    );
  };

  const expiryToSend = (): number | undefined => {
    if (typedExpiry === null) return storedExpiry ?? undefined;
    return typedExpiry === "" ? undefined : new Date(typedExpiry).getTime();
  };

  const attempt = (next: Permission[]): void => {
    setError(null);
    setDenied(false);
    // A cell with no stored row is never written: there is nothing to delete
    // and nothing to insert, so the editor just closes. A stored row that has
    // expired is still a row, and clearing it is the PUT below.
    if (next.length === 0 && !stored) {
      onClose();
      return;
    }
    // A clear stores no row, so it carries no expiry: the route refuses a number
    // no `Date` holds, and the grant would stand.
    const expiresAt = next.length === 0 ? undefined : expiryToSend();
    // A `datetime-local` input sanitizes its own value to "" or a parseable
    // one, so this is for the browser that degrades the type to a text field:
    // without it the unparseable value goes out as `NaN` → JSON `null` and
    // comes back a schema 400, which describes the wrong thing.
    if (expiresAt !== undefined && Number.isNaN(expiresAt)) {
      setError("Expiry is not a valid date and time.");
      return;
    }
    const firstGrant = !secretGated && next.length > 0;
    const lastGrant = secretGated && next.length === 0 && onlyHolder;
    if (firstGrant || lastGrant) {
      setPending({
        permissions: next,
        expiresAt,
        message: firstGrant
          ? `${secret.handle}: first grant — until now no agent or tool token could reach this secret`
          : `${secret.handle}: last grant — no agent or tool token will be able to reach this secret`,
      });
      return;
    }
    write(next, expiresAt, false);
  };

  const frozen = pending !== null || busy;

  return (
    <section id="cell-editor" class="panel">
      <h2>
        {agent.name} × {secret.handle}
      </h2>
      <div class="perm-grid">
        {GRANTABLE.map((permission) => (
          <label key={permission} for={`perm-${permission}`}>
            <input
              id={`perm-${permission}`}
              type="checkbox"
              checked={selected.includes(permission)}
              disabled={frozen}
              onChange={() => toggle(permission)}
            />
            {permission}
          </label>
        ))}
      </div>
      <label for="grant-expires">Expires</label>
      <input
        id="grant-expires"
        type="datetime-local"
        value={typedExpiry ?? shownExpiry}
        disabled={frozen}
        aria-describedby={blankOverStored ? "grant-expires-note" : undefined}
        onInput={(e) => setTypedExpiry(e.currentTarget.value)}
      />
      {blankOverStored && (
        <p id="grant-expires-note" class="empty">
          {typedExpiry === null ? (
            <>
              Stored expiry: <span class="mono">{timeText(storedExpiry)}</span>.{" "}
              {Number.isNaN(new Date(storedExpiry).getTime())
                ? "No date holds this number and the server refuses to save it: enter a date, or clear the grant."
                : "This field cannot show it; Save sends it as stored unless the field is changed."}
            </>
          ) : (
            "The field no longer holds a date: Save stores the grant without an expiry."
          )}
        </p>
      )}
      <p class="empty">
        <code>create</code> is not grantable per secret — token scope alone governs it.{" "}
        <code>admin</code> implies every other permission.
      </p>
      {pending === null ? (
        <p>
          <button type="button" disabled={busy} onClick={() => attempt(selected)}>
            Save
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => attempt([])}>
            Clear
          </button>{" "}
          <button type="button" disabled={busy} onClick={onClose}>
            Cancel
          </button>
        </p>
      ) : (
        <>
          <p class="mono">{pending.message}</p>
          <p>
            <button
              type="button"
              disabled={busy}
              onClick={() => write(pending.permissions, pending.expiresAt, true)}
            >
              Confirm
            </button>{" "}
            <button type="button" disabled={busy} onClick={() => setPending(null)}>
              Cancel
            </button>
          </p>
        </>
      )}
      {error !== null && <p class="error-text">{error}</p>}
      {denied && (
        <p class="empty">
          This session's token holds no grant on {secret.handle}; every token caller needs its own
          grant on every secret. From a trusted CLI: <code>{grantCommand(secret.handle)}</code>
        </p>
      )}
    </section>
  );
}

/**
 * The permission matrix: agents down, secrets across. One `listAgentPolicies`
 * per agent drives the cells; one `getAccessPolicies` per COLUMN drives the
 * header marker, so a secret held only by a `tool`, `user` or `project`
 * principal reads as granted instead of as reachable from the CLI alone. A
 * column the caller is refused keeps `null` and falls back to the agent rows —
 * the agents-only view, which is what a scoped admin token sees. The cells and
 * the first-/last-grant confirmation stay agent-keyed: a confirmation step that
 * appeared or vanished with a per-secret refusal would be worse than one
 * computed from the rows on screen. So a secret held only by a `tool`
 * principal reads `granted` while the editor still predicts "first grant"
 * (`gated_before` counts every principal type), which the notice after the PUT
 * corrects; the alternative — keying the prediction on the column read —
 * was rejected because it would appear or vanish with a per-secret refusal.
 */
export function PermissionsPage({ api }: { api: ApiClient }) {
  const route = useHashRoute();
  const [showInactive, setShowInactive] = useState(false);
  const [filter, setFilter] = useState("");
  const [target, setTarget] = useState<EditorTarget | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const preselect = preselectedSecret(route);

  const matrix = useAsync<Matrix>(async () => {
    const [agents, secrets] = await Promise.all([
      api.listAgents(showInactive ? "all" : "active"),
      api.listSecrets(),
    ]);
    const lists = await Promise.all(agents.map((a) => api.listAgentPolicies(a.name)));
    const grants: GrantMap = new Map();
    agents.forEach((a, index) => {
      const byHandle = new Map<string, AgentPolicy>();
      for (const p of lists[index] ?? []) byHandle.set(p.handle, p);
      grants.set(a.name, byHandle);
    });
    // One read per COLUMN, never per loaded secret: the route writes a
    // secret.read { config: "access_policies" } row per call. A caller without
    // the per-secret exemption is refused each one, and `null` records that
    // rather than an empty list. `preselect` is a dep — widening back to every
    // column needs the other columns' rows — while `filter` is read here and is
    // not: it only ever narrows a set already fetched, and a load per keystroke
    // would be an audit row per keystroke.
    const columns = columnSecrets(secrets, preselect, filter);
    const rows = await Promise.all(
      columns.map((s) => api.getAccessPolicies(s.handle).catch(() => null)),
    );
    const holders: HolderMap = new Map();
    columns.forEach((s, index) => holders.set(s.handle, rows[index] ?? null));
    return { agents, secrets, grants, holders };
  }, [showInactive, preselect]);

  const agents = matrix.data?.agents ?? [];
  const loadedSecrets = matrix.data?.secrets ?? [];
  const visibleSecrets = columnSecrets(loadedSecrets, preselect, filter);
  const now = Date.now();

  const holders = (handle: string): Agent[] =>
    agents.filter(
      (a) => liveGrant(matrix.data?.grants.get(a.name)?.get(handle), now) !== undefined,
    );

  /**
   * The unexpired rows on a secret from every principal type — `undefined`
   * where the page has no answer for that column (never fetched, or refused).
   */
  const principalHolders = (handle: string): AccessPolicy[] | undefined => {
    const rows = matrix.data?.holders.get(handle);
    if (rows === undefined || rows === null) return undefined;
    return rows.filter((p) => p.expires_at === null || p.expires_at > now);
  };

  const granted = (handle: string): boolean => {
    const rows = principalHolders(handle);
    return rows === undefined ? holders(handle).length > 0 : rows.length > 0;
  };

  /** `tool:ci-runner` — the holders no agent row on screen accounts for. */
  const otherPrincipals = (handle: string): string[] =>
    (principalHolders(handle) ?? [])
      .filter((p) => p.principal_type !== "agent")
      .map((p) => `${p.principal_type}:${p.principal_id}`);

  // `predicted` says a confirmation step was shown. A prediction the engine
  // then disproves is stated rather than dropped: the operator confirmed one
  // outcome and got another.
  const onSaved = (
    secret: SecretInfo,
    result: SetAgentPermissionsResult,
    predicted: boolean,
  ): void => {
    setNotice(
      result.gated_before !== result.gated_after
        ? result.gated_after
          ? `${secret.handle} received its first grant: agent and tool tokens with a cell can now reach it.`
          : `${secret.handle} has no grants left: no agent or tool token can reach it.`
        : predicted
          ? result.gated_after
            ? `No change: ${secret.handle} already had grants.`
            : `No change: ${secret.handle} still has no grants.`
          : null,
    );
    setTarget(null);
    matrix.reload();
  };

  const targetHolders = target === null ? [] : holders(target.secret.handle);

  return (
    <>
      <h1>Permissions</h1>
      <p class="empty">
        Rows are agents, columns secrets. Every secret is gated: a token caller is refused unless it
        holds a matching cell here, and a secret with no grants is reachable only from the trusted
        CLI or a user-type admin token. Empty cells are never written.
      </p>
      <div class="panel">
        <label for="secret-filter">Filter secrets</label>
        <input
          id="secret-filter"
          autocomplete="off"
          value={filter}
          disabled={preselect !== null}
          onInput={(e) => setFilter(e.currentTarget.value)}
        />
        <label for="show-inactive">
          <input
            id="show-inactive"
            type="checkbox"
            checked={showInactive}
            onChange={(e) => setShowInactive(e.currentTarget.checked)}
          />
          Show inactive agents
        </label>
        {preselect !== null && (
          <p class="empty">
            Showing one secret. <a href="#/permissions">Show all secrets</a>
          </p>
        )}
      </div>

      {notice !== null && <p class="empty">{notice}</p>}
      {matrix.error && <p class="error-text">{matrix.error.message}</p>}
      {matrix.data !== null && agents.length === 0 && (
        <p class="empty">
          No agents to show. Register one with <code>harpoc agent register &lt;name&gt;</code>.
        </p>
      )}
      {matrix.data !== null && loadedSecrets.length === 0 && (
        <p class="empty">No secrets to show.</p>
      )}
      {loadedSecrets.length > 0 && visibleSecrets.length === 0 && (
        <p class="empty">No secrets match the filter.</p>
      )}

      {agents.length > 0 && visibleSecrets.length > 0 && (
        <TableScroll label="Permission matrix">
          <table class="matrix">
            <thead>
              <tr>
                <th>agent</th>
                {visibleSecrets.map((s) => {
                  const others = otherPrincipals(s.handle);
                  return (
                    <th key={s.handle}>
                      <span class="mono">{s.name}</span>
                      <br />
                      <span class="muted">{s.project ?? "-"}</span>
                      <br />
                      {granted(s.handle) ? (
                        <span class="chip">granted</span>
                      ) : (
                        <span class="chip" data-tone="warn">
                          no grants
                        </span>
                      )}
                      {others.length > 0 && (
                        <>
                          <br />
                          <span class="muted">
                            +{others.length} other principal{others.length === 1 ? "" : "s"}:{" "}
                            {others.join(", ")}
                          </span>
                        </>
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {agents.map((a) => {
                const readonly = a.status !== "active";
                const row = matrix.data?.grants.get(a.name);
                return (
                  <tr key={a.id}>
                    <th scope="row">
                      <a href={`#/agents/${encodeURIComponent(a.name)}`}>{a.name}</a>{" "}
                      {readonly && <StatusChip status={a.status} />}
                    </th>
                    {visibleSecrets.map((s) => {
                      const grant = liveGrant(row?.get(s.handle), now);
                      return (
                        <td
                          key={s.handle}
                          data-agent={a.name}
                          data-secret={s.handle}
                          data-readonly={readonly ? "true" : undefined}
                          data-clickable={readonly ? undefined : "true"}
                          onClick={
                            readonly
                              ? undefined
                              : () => {
                                  setNotice(null);
                                  setTarget({ agent: a, secret: s });
                                }
                          }
                        >
                          {grant === undefined
                            ? "—"
                            : grant.permissions.map((p) => (
                                <span key={p} class="chip">
                                  {p}
                                </span>
                              ))}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableScroll>
      )}

      {target !== null && (
        <CellEditor
          key={`${target.agent.name}|${target.secret.handle}`}
          api={api}
          agent={target.agent}
          secret={target.secret}
          stored={matrix.data?.grants.get(target.agent.name)?.has(target.secret.handle) === true}
          current={liveGrant(
            matrix.data?.grants.get(target.agent.name)?.get(target.secret.handle),
            now,
          )}
          secretGated={targetHolders.length > 0}
          onlyHolder={targetHolders.length === 1 && targetHolders[0]?.name === target.agent.name}
          hintsGrant={(code) =>
            code === "ACCESS_DENIED" ||
            (code === "SECRET_NOT_FOUND" &&
              loadedSecrets.some((s) => s.handle === target.secret.handle))
          }
          onClose={() => setTarget(null)}
          onSaved={(result, predicted) => onSaved(target.secret, result, predicted)}
        />
      )}
    </>
  );
}
