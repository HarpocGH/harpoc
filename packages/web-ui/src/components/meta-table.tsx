import { timeText } from "../time";
import { TableScroll } from "./table-scroll";

const TIME_KEY = /(?:_at|^not_before|^not_after)$/;

function cellText(key: string, value: unknown): string {
  if (typeof value === "number" && TIME_KEY.test(key)) return timeText(value);
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

/**
 * Generic key-and-value renderer for detail panels: it shows whatever the
 * metadata-only API returned and nothing more — no hand-listed field set to
 * drift out of sync with the wire, and nothing here to teach it a new route. A
 * time is told by its key, since the wire sends it as a bare number.
 */
export function MetaTable({ label, entries }: { label: string; entries: Record<string, unknown> }) {
  const rows = Object.entries(entries).filter(([, v]) => v !== undefined);
  if (rows.length === 0) return <p class="empty">No data.</p>;
  return (
    <TableScroll label={label}>
      <table>
        <tbody>
          {rows.map(([key, value]) => (
            <tr key={key}>
              <th scope="row">{key}</th>
              <td>{cellText(key, value)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}
