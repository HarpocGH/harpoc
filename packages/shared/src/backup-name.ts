const COPY_NAME = /^harpoc-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z\.db$/;

/** A copy's name for `at`, in UTC to the second: `harpoc-20261119T101500Z.db`. */
export function backupFileName(at: Date): string {
  return `harpoc-${at.toISOString().slice(0, 19).replace(/[-:]/g, "")}Z.db`;
}

/** The epoch milliseconds a copy's name stands for; null for any other name, a stamp that is no date of the calendar included. */
export function parseBackupFileName(name: string): number | null {
  const match = COPY_NAME.exec(name);
  if (match === null) return null;
  const [, year, month, day, hour, minute, second] = match.map(Number);
  const at = Date.UTC(
    year as number,
    (month as number) - 1,
    day as number,
    hour as number,
    minute as number,
    second as number,
  );
  return backupFileName(new Date(at)) === name ? at : null;
}
