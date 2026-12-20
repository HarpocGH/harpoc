import { describe, expect, it } from "vitest";
import { backupFileName, parseBackupFileName } from "./backup-name.js";

const AT = Date.UTC(2026, 10, 19, 10, 15, 0);
const NAME = "harpoc-20261119T101500Z.db";
const TEMP = `${NAME}.0123456789ab.tmp`;
const SIDES = ["-journal", "-wal", "-shm"];

describe("backup names", () => {
  it("a name round-trips", () => {
    expect(backupFileName(new Date(AT))).toBe(NAME);
    expect(backupFileName(new Date(AT + 999))).toBe(NAME);
    expect(parseBackupFileName(NAME)).toBe(AT);
    expect(parseBackupFileName(backupFileName(new Date(Date.UTC(2027, 0, 2, 3, 4, 5))))).toBe(
      Date.UTC(2027, 0, 2, 3, 4, 5),
    );
  });

  it("harpoc-x.db, a copy's name with .tmp after it, a 13-digit date and vault.db are no copies", () => {
    for (const name of [
      "harpoc-x.db",
      `${NAME}.tmp`,
      "harpoc-2026111T101500Z.db",
      "harpoc-20261119T10150Z.db",
      "vault.db",
      TEMP,
      `${NAME} `,
      `x${NAME}`,
      ...SIDES.map((side) => `${NAME}${side}`),
      ...SIDES.map((side) => `${TEMP}${side}`),
    ]) {
      expect(parseBackupFileName(name), name).toBeNull();
    }
  });

  it("a stamp that is no date of the calendar is no copy", () => {
    for (const name of [
      "harpoc-20261319T101500Z.db",
      "harpoc-20260230T101500Z.db",
      "harpoc-20261119T241500Z.db",
      "harpoc-20261119T106000Z.db",
      "harpoc-00501119T101500Z.db",
    ]) {
      expect(parseBackupFileName(name), name).toBeNull();
    }
  });
});
