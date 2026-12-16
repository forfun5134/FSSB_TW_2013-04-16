import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAccount, findAccountByLogin, migrate, openDb, verifyPassword } from "../src/db/sqlite";

function withDb(fn: (dbPath: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "fssb-test-"));
  const dbPath = join(dir, "test.db");
  try {
    fn(dbPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("sqlite migrations (docs/08 §4)", () => {
  test("migrate creates all tables and is idempotent", () => {
    withDb((dbPath) => {
      const db = openDb(dbPath);
      const ran1 = migrate(db);
      expect(ran1).toContain("001_init.sql");
      const tables = db
        .query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .all() as Array<{ name: string }>;
      const names = tables.map((t) => t.name);
      for (const want of [
        "accounts",
        "characters",
        "items",
        "skills",
        "match_history",
        "server_meta",
        "item_defs",
        "skill_defs",
      ]) {
        expect(names).toContain(want);
      }
      const ran2 = migrate(db);
      expect(ran2).toHaveLength(0);
      db.close();
    });
  });

  test("account create/find/verify round-trip", () => {
    withDb((dbPath) => {
      const db = openDb(dbPath);
      migrate(db);
      const acc = createAccount(db, "player1", "secret-pw");
      expect(acc.login_id).toBe("player1");
      const found = findAccountByLogin(db, "player1");
      expect(found).not.toBeNull();
      expect(verifyPassword(found!, "secret-pw")).toBe(true);
      expect(verifyPassword(found!, "wrong")).toBe(false);
      expect(findAccountByLogin(db, "nobody")).toBeNull();
      // unique constraint
      expect(() => createAccount(db, "player1", "x")).toThrow();
      db.close();
    });
  });
});
