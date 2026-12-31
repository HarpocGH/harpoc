import type { AuditEventType, PrincipalType } from "@harpoc/shared";
import { useState } from "preact/hooks";
import type { ApiClient, AuditVerifyReport } from "../api/client";
import { TableScroll } from "../components/table-scroll";
import { useAsync } from "../hooks";
import { timeText } from "../time";

const PRINCIPAL_TYPES: PrincipalType[] = ["agent", "tool", "project", "user"];

/**
 * The `?principal_type=&principal_id=` prefilter the agent-detail page's "open
 * in Audit" link carries. `URLSearchParams` already decodes, so the value is
 * taken as it comes — decoding a second time would corrupt a principal id
 * carrying a percent sign. The type is checked against the union rather than
 * passed through: unlike the free-text event-type input, the control is a
 * closed vocabulary, and seeding a `<select>` with a value none of its options
 * carry desynchronises what is displayed from what is queried.
 */
function hashQuery(): URLSearchParams {
  const hash = window.location.hash;
  const query = hash.indexOf("?");
  return new URLSearchParams(query === -1 ? "" : hash.slice(query + 1));
}

export function AuditPage({ api }: { api: ApiClient }) {
  const [eventType, setEventType] = useState("");
  const [successFilter, setSuccessFilter] = useState<"all" | "ok" | "failed">("all");
  const [limit, setLimit] = useState(100);
  const [principalType, setPrincipalType] = useState<PrincipalType | "">(() => {
    const value = hashQuery().get("principal_type");
    return PRINCIPAL_TYPES.find((t) => t === value) ?? "";
  });
  const [principalId, setPrincipalId] = useState(() => hashQuery().get("principal_id") ?? "");
  const [showReads, setShowReads] = useState(false);
  const [eventTypeDraft, setEventTypeDraft] = useState(eventType);
  const [principalIdDraft, setPrincipalIdDraft] = useState(principalId);
  const [limitDraft, setLimitDraft] = useState(String(limit));
  const [report, setReport] = useState<AuditVerifyReport | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const events = useAsync(
    () =>
      api.queryAudit({
        // The API rejects an unknown event type with 400 — that refusal is
        // surfaced as the load error, not pre-empted with client-side
        // validation against the known-type union.
        event_type: eventType === "" ? undefined : (eventType as AuditEventType),
        exclude_event_type: showReads || eventType === "vault.read" ? undefined : "vault.read",
        success: successFilter === "all" ? undefined : successFilter === "ok",
        principal_type: principalType === "" ? undefined : principalType,
        principal_id: principalId === "" ? undefined : principalId,
        limit,
      }),
    [eventType, showReads, successFilter, principalType, principalId, limit],
  );

  const onApply = (event: Event): void => {
    event.preventDefault();
    setEventType(eventTypeDraft);
    setPrincipalId(principalIdDraft);
    const next = Number(limitDraft) || 100;
    setLimit(next);
    setLimitDraft(String(next));
  };

  return (
    <>
      <h1>Audit</h1>
      <form class="panel" noValidate onSubmit={onApply}>
        <label for="event-type">Event type</label>
        <input
          id="event-type"
          value={eventTypeDraft}
          onInput={(e) => setEventTypeDraft(e.currentTarget.value)}
        />
        <label for="outcome">Outcome</label>
        <select
          id="outcome"
          value={successFilter}
          onChange={(e) => setSuccessFilter(e.currentTarget.value as "all" | "ok" | "failed")}
        >
          <option value="all">all</option>
          <option value="ok">ok</option>
          <option value="failed">failed</option>
        </select>
        <label for="principal-type">Principal type</label>
        <select
          id="principal-type"
          value={principalType}
          onChange={(e) => setPrincipalType(e.currentTarget.value as PrincipalType | "")}
        >
          <option value="">all</option>
          {PRINCIPAL_TYPES.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
        <label for="principal-id">Principal id</label>
        <input
          id="principal-id"
          autocomplete="off"
          value={principalIdDraft}
          onInput={(e) => setPrincipalIdDraft(e.currentTarget.value)}
        />
        <label for="limit">Limit</label>
        <input
          id="limit"
          type="number"
          min={1}
          max={1000}
          value={limitDraft}
          onInput={(e) => setLimitDraft(e.currentTarget.value)}
        />
        <button type="submit">Apply</button>
        <label for="show-reads">
          <input
            id="show-reads"
            type="checkbox"
            checked={showReads}
            onChange={(e) => setShowReads(e.currentTarget.checked)}
          />
          show reads
        </label>
        <button
          type="button"
          onClick={() => {
            setVerifyError(null);
            api.verifyAuditChain().then(setReport, (err: unknown) => {
              setVerifyError(err instanceof Error ? err.message : String(err));
            });
          }}
        >
          Verify chain
        </button>
        {report !== null && report.valid && (
          <p class="mono" style="color: var(--patina)">
            chain intact — {report.checked} rows checked
          </p>
        )}
        {report !== null && !report.valid && (
          <p class="error-text">chain broken at row {report.first_broken_id ?? "?"}</p>
        )}
        {verifyError !== null && <p class="error-text">{verifyError}</p>}
      </form>

      {events.error && <p class="error-text">{events.error.message}</p>}
      {events.data && events.data.length === 0 && (
        <p class="empty">
          No matching events. The trail starts at <code>vault.unlock</code>.
        </p>
      )}
      {events.data && events.data.length > 0 && (
        <TableScroll label="Audit events">
          <table>
            <thead>
              <tr>
                <th>time</th>
                <th>event</th>
                <th>principal</th>
                <th>ip</th>
                <th>outcome</th>
              </tr>
            </thead>
            <tbody>
              {events.data.map((e) => (
                <tr key={e.id}>
                  <td>{timeText(e.timestamp)}</td>
                  <td>{e.event_type}</td>
                  <td>{e.principal_id ?? "-"}</td>
                  <td>{e.ip_address ?? "-"}</td>
                  <td>
                    <span class="chip" data-tone={e.success ? "ok" : "bad"}>
                      {e.success ? "ok" : "failed"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </>
  );
}
