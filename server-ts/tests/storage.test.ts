import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { AccountStore, validateAccountName } from "../src/storage/store.ts";
import { MAX_CURRENCY_I32 } from "../src/protocol/packets.ts";

const stores: AccountStore[] = [];
const tempDirs: string[] = [];

afterEach(() => {
  while (stores.length) stores.pop()!.close();
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

function memoryStore(): AccountStore {
  const store = new AccountStore(":memory:", { authKdfConcurrency: 2 });
  store.open();
  stores.push(store);
  return store;
}

describe("SQLite schema v3 port", () => {
  test("rejects excessive direct AccountStore KDF concurrency before opening the database", () => {
    expect(() => new AccountStore(":memory:", { authKdfConcurrency: 0 })).toThrow(/KDF concurrency/);
    expect(() => new AccountStore(":memory:", { authKdfConcurrency: 33 })).toThrow(/KDF concurrency/);
    expect(() => new AccountStore(":memory:", { authKdfConcurrency: 1.5 })).toThrow(/KDF concurrency/);
  });

  test("creates schema-v3 identity tables, casefold triggers, and monotonic counters", async () => {
    const store = memoryStore();
    const rows = store.runImmediate((db) => db.query("PRAGMA table_info(characters)").all() as Array<{ name: string }>);
    const columns = new Set(rows.map((row) => row.name));
    for (const name of ["char_id", "name_key", "bp", "sp", "owned_items_json", "stats22_json"]) {
      expect(columns.has(name)).toBe(true);
    }
    const version = store.runImmediate((db) => (db.query("SELECT value FROM meta WHERE key='schema_version'").get() as { value: number }).value);
    expect(version).toBe(3);
    const uidCounter = store.runImmediate((db) => (db.query("SELECT value FROM meta WHERE key='next_uid'").get() as { value: number }).value);
    expect(uidCounter).toBe(1001);

    const created = await awaitLogin(store, "AccountOne", "pass123");
    expect(created.uid).toBe(1001);
    expect(created.characters).toHaveLength(1);
    expect(created.characters[0]?.charType).toBe(1);
    // Matches the Python source's default_items(1); types 4 and 5 have a different female outfit.
    expect(created.characters[0]?.items).toEqual([2111221, 2313381, 2411061, 2510731]);
  });

  test("rejects invalid direct starter templates without creating an account", async () => {
    const store = memoryStore();
    const invalidTemplates = [
      { defaultCharacterType: 0 },
      { defaultCharacterType: 1.5 },
      { defaultCharacterPosition: 3 },
      { defaultCharacterHeight: 159 },
    ];
    for (let index = 0; index < invalidTemplates.length; index += 1) {
      const name = `invalid-template-${index}`;
      await expect(store.authenticateFresh(name, "", {
        mode: "open",
        ...invalidTemplates[index],
      })).rejects.toThrow(/defaultCharacter/);
      expect(store.getAccount(name)).toBeNull();
    }
  });

  test("creates configured starter templates matching Python default_items for all five character types", async () => {
    const store = memoryStore();
    const expectedItems = [
      [2_111_221, 2_313_381, 2_411_061, 2_510_731],
      [2_111_221, 2_313_381, 2_411_061, 2_510_731],
      [2_111_221, 2_313_381, 2_411_061, 2_510_731],
      [2_112_881, 2_313_461, 426_001, 2_510_731],
      [2_112_881, 2_313_461, 426_001, 2_510_731],
    ];
    for (let index = 0; index < expectedItems.length; index += 1) {
      const type = index + 1;
      const position = index % 3;
      const height = 160 + index * 10;
      const created = await store.authenticateFresh(`template${type}`, "pass123", {
        mode: "register",
        iterations: 1000,
        defaultCharacterType: type,
        defaultCharacterPosition: position,
        defaultCharacterHeight: height,
      });
      expect(created.ok).toBe(true);
      if (!created.ok) continue;
      const character = created.account.characters[0]!;
      expect(character.charType).toBe(type);
      expect(character.position).toBe(position);
      expect(character.height).toBe(height);
      expect(character.items).toEqual(expectedItems[index]);
      const ownedItems = store.runImmediate((db) => db.query(
        "SELECT owned_items_json FROM characters WHERE account=?",
      ).get(`template${type}`) as { owned_items_json: string });
      expect(JSON.parse(ownedItems.owned_items_json).map((item: unknown[]) => item[0]))
        .toEqual(expectedItems[index]);
    }

    const empty = await store.authenticateFresh("restart-empty", "", {
      mode: "open", autoCreateCharacter: false, initialBp: 75, initialSp: 4,
    });
    expect(empty.ok).toBe(true);
    if (!empty.ok) return;
    expect(empty.account.characters).toHaveLength(0);
    expect(store.ensureExistingStarterCharacters({
      autoCreateCharacter: false,
      defaultCharacterType: 4,
      defaultCharacterPosition: 2,
      defaultCharacterHeight: 200,
    })).toBe(0);
    expect(store.getAccount("restart-empty")?.characters).toHaveLength(0);

    const recovered = store.ensureExistingStarterCharacters({
      autoCreateCharacter: true,
      defaultCharacterName: "Recovery",
      defaultCharacterType: 4,
      defaultCharacterPosition: 2,
      defaultCharacterHeight: 200,
      initialBp: 700,
      initialSp: 8,
    });
    expect(recovered).toBe(1);
    expect(store.ensureExistingStarterCharacters({ autoCreateCharacter: true })).toBe(0);
    const restarted = store.getAccount("restart-empty")!;
    expect(restarted.selectedChar).toBe(0);
    expect(restarted.characters[0]).toMatchObject({
      name: "Recovery", charType: 4, position: 2, height: 200, bp: 700, sp: 8,
      items: expectedItems[3],
    });
    const currency = store.runImmediate((db) => db.query(
      "SELECT selected_char,points,cash FROM accounts WHERE name=?",
    ).get("restart-empty") as { selected_char: number; points: number; cash: number });
    expect(currency).toEqual({ selected_char: 0, points: 700, cash: 8 });
  });

  test("binds and verifies CP950 PBKDF2 credentials; wrong passwords and bad input fail closed", async () => {
    const store = memoryStore();
    expect(validateAccountName("\u00a2")).toBeNull(); // Python CP950 encodes this as A246 without a decode round-trip.
    const first = await store.authenticateFresh("測試帳號", "密碼", { mode: "register", iterations: 1000 });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.account.uid).toBe(1001);
    expect(first.account.ticket).toMatch(/^[0-9A-F]{36}$/);
    expect(first.sessionToken).toMatch(/^[0-9A-F]{20}$/);
    expect(first.account.characters[0]?.bp).toBe(5000);

    const wrong = await store.authenticateFresh("測試帳號", "不正確", { mode: "register", iterations: 1000 });
    expect(wrong).toEqual({ ok: false, code: -3 });
    const tooLong = await store.authenticateFresh("newaccount", "a".repeat(33), { mode: "register", iterations: 1000 });
    expect(tooLong).toEqual({ ok: false, code: -3 });
    const unrepresentable = await store.authenticateFresh("newaccount", "🙂", { mode: "register", iterations: 1000 });
    expect(unrepresentable).toEqual({ ok: false, code: -3 });

    const caseVariant = await store.authenticateFresh("測試帳號", "密碼", { mode: "register", iterations: 1000 });
    expect(caseVariant.ok).toBe(true);
    if (caseVariant.ok) expect(caseVariant.account.uid).toBe(first.account.uid);
  });

  test("shares the signed-i32 currency ceiling across starter and stored character balances", async () => {
    const store = memoryStore();
    const maximum = await store.authenticateFresh("currency-max", "", {
      mode: "open", initialBp: MAX_CURRENCY_I32, initialSp: MAX_CURRENCY_I32,
    });
    expect(maximum.ok).toBe(true);
    if (maximum.ok) {
      expect(maximum.account.characters[0]?.bp).toBe(MAX_CURRENCY_I32);
      expect(maximum.account.characters[0]?.sp).toBe(MAX_CURRENCY_I32);
    }

    const normalized = await store.authenticateFresh("currency-negative", "", {
      mode: "open", initialBp: -1, initialSp: -50,
    });
    expect(normalized.ok).toBe(true);
    if (normalized.ok) {
      expect(normalized.account.characters[0]?.bp).toBe(0);
      expect(normalized.account.characters[0]?.sp).toBe(0);
    }

    await expect(store.authenticateFresh("currency-overflow", "", {
      mode: "open", initialBp: MAX_CURRENCY_I32 + 1,
    })).rejects.toThrow(/signed-i32 currency range/);

    store.runImmediate((db) => db.query("UPDATE characters SET bp=? WHERE account=?")
      .run(MAX_CURRENCY_I32 + 1, "currency-max"));
    expect(() => store.getAccount("currency-max")).toThrow(/signed-i32 currency range/);
    const retained = store.runImmediate((db) => db.query("SELECT bp FROM characters WHERE account=?")
      .get("currency-max") as { bp: number });
    expect(retained.bp).toBe(MAX_CURRENCY_I32 + 1);
  });

  test("allocates unique account IDs and starter names for concurrent registrations", async () => {
    const store = memoryStore();
    const [a, b] = await Promise.all([
      store.authenticateFresh("alpha", "first", { mode: "register", iterations: 1000 }),
      store.authenticateFresh("beta", "second", { mode: "register", iterations: 1000 }),
    ]);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    if (a.ok && b.ok) {
      expect(a.account.uid).not.toBe(b.account.uid);
      expect([a.account.characters[0]?.name, b.account.characters[0]?.name].sort())
        .toEqual(["TestPlayer", "TestPlayer2"]);
    }
  });

  test("two SQLite connections race to bind one passwordless account without granting a wrong password", async () => {
    const dir = mkdtempSync(join(tmpdir(), "fssb-ts-auth-race-"));
    tempDirs.push(dir);
    const path = join(dir, "race.sqlite");
    const firstStore = new AccountStore(path, { authKdfConcurrency: 2 });
    firstStore.open();
    stores.push(firstStore);
    const seed = await firstStore.authenticateFresh("race-user", "", { mode: "open" });
    expect(seed.ok).toBe(true);

    const secondStore = new AccountStore(path, { authKdfConcurrency: 2 });
    secondStore.open();
    stores.push(secondStore);
    const [firstBind, secondBind] = await Promise.all([
      firstStore.authenticateFresh("race-user", "shared-secret", { mode: "register", iterations: 1000 }),
      secondStore.authenticateFresh("race-user", "shared-secret", { mode: "register", iterations: 1000 }),
    ]);
    expect(firstBind.ok).toBe(true);
    expect(secondBind.ok).toBe(true);
    if (firstBind.ok && secondBind.ok) {
      expect(firstBind.account.uid).toBe(seed.ok ? seed.account.uid : -1);
      expect(secondBind.account.uid).toBe(firstBind.account.uid);
      expect(firstBind.account.characters).toHaveLength(1);
      expect(secondBind.account.characters).toHaveLength(1);
    }

    const strictLogin = await firstStore.authenticateFresh("race-user", "shared-secret", { mode: "strict", iterations: 1000 });
    expect(strictLogin.ok).toBe(true);
    const wrongPassword = await secondStore.authenticateFresh("race-user", "other-secret", { mode: "register", iterations: 1000 });
    expect(wrongPassword).toEqual({ ok: false, code: -3 });
  });

  test("banned accounts produce -50, strict mode refuses unbound accounts, and open mode is explicit", async () => {
    const store = memoryStore();
    const created = await store.authenticateFresh("unbound", "", { mode: "open" });
    expect(created.ok).toBe(true);
    expect(store.setBan("unbound", true, "停權測試" )).toBe(true);
    const banned = await store.authenticateFresh("unbound", "", { mode: "open" });
    expect(banned).toEqual({ ok: false, code: -50, message: "停權測試" });
    expect(store.setBan("unbound", false)).toBe(true);
    const strict = await store.authenticateFresh("unbound", "some-pass", { mode: "strict", iterations: 1000 });
    expect(strict).toEqual({ ok: false, code: -3 });
  });

  test("BEGIN IMMEDIATE changes roll back as one unit on failure", () => {
    const store = memoryStore();
    expect(() => store.runImmediate((db) => {
      db.query("UPDATE meta SET value=9999 WHERE key='next_uid'").run();
      throw new Error("abort transaction");
    })).toThrow("abort transaction");
    const value = store.runImmediate((db) => (db.query("SELECT value FROM meta WHERE key='next_uid'").get() as { value: number }).value);
    expect(value).toBe(1001);
  });

  test("migrates a legacy v1 identity schema without losing a character", () => {
    const dir = mkdtempSync(join(tmpdir(), "fssb-ts-v1-"));
    tempDirs.push(dir);
    const path = join(dir, "legacy.sqlite");
    const raw = new Database(path);
    raw.exec(`
      PRAGMA foreign_keys=ON;
      CREATE TABLE meta(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
      INSERT INTO meta VALUES('schema_version',1);
      CREATE TABLE accounts(
        name TEXT PRIMARY KEY COLLATE NOCASE, uid INTEGER NOT NULL UNIQUE,
        ticket TEXT NOT NULL DEFAULT '', pw_salt BLOB NOT NULL DEFAULT X'',
        pw_hash BLOB NOT NULL DEFAULT X'', pw_iters INTEGER NOT NULL DEFAULT 0,
        selected_char INTEGER NOT NULL DEFAULT 0, points INTEGER NOT NULL DEFAULT 5000,
        cash INTEGER NOT NULL DEFAULT 0, trophies INTEGER NOT NULL DEFAULT 0,
        champion_count INTEGER NOT NULL DEFAULT 0, is_gm INTEGER NOT NULL DEFAULT 0,
        banned INTEGER NOT NULL DEFAULT 0, ban_reason TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL, last_login REAL NOT NULL DEFAULT 0,
        extra_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE characters(
        char_id INTEGER PRIMARY KEY, account TEXT NOT NULL COLLATE NOCASE REFERENCES accounts(name) ON DELETE CASCADE,
        slot INTEGER NOT NULL, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        level INTEGER NOT NULL DEFAULT 1, char_type INTEGER NOT NULL DEFAULT 1,
        face INTEGER NOT NULL DEFAULT 0, height INTEGER NOT NULL DEFAULT 180,
        position INTEGER NOT NULL DEFAULT 0, items_json TEXT NOT NULL DEFAULT '[]',
        extra_json TEXT NOT NULL DEFAULT '{}', UNIQUE(account,slot)
      );
      INSERT INTO accounts(name,uid,created_at) VALUES('Legacy',1001,1.0);
      INSERT INTO characters(char_id,account,slot,name,items_json) VALUES(77,'Legacy',0,'OldPlayer','[2111221]');
    `);
    raw.close();
    const store = new AccountStore(path);
    stores.push(store);
    store.open();
    const account = store.getAccount("legacy");
    expect(account?.uid).toBe(1001);
    expect(account?.characters[0]?.charId).toBe(77);
    expect(account?.characters[0]?.items).toEqual([2111221]);
    const version = store.runImmediate((db) => (db.query("SELECT value FROM meta WHERE key='schema_version'").get() as { value: number }).value);
    expect(version).toBe(3);
  });

  test("casefold-colliding legacy accounts are rejected and the migration rolls back", () => {
    const dir = mkdtempSync(join(tmpdir(), "fssb-ts-collision-"));
    tempDirs.push(dir);
    const path = join(dir, "legacy.sqlite");
    const raw = new Database(path);
    raw.exec(`
      CREATE TABLE meta(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
      INSERT INTO meta VALUES('schema_version',1);
      CREATE TABLE accounts(
        name TEXT NOT NULL, uid INTEGER NOT NULL UNIQUE, ticket TEXT NOT NULL DEFAULT '',
        pw_salt BLOB NOT NULL DEFAULT X'', pw_hash BLOB NOT NULL DEFAULT X'', pw_iters INTEGER NOT NULL DEFAULT 0,
        selected_char INTEGER NOT NULL DEFAULT 0, points INTEGER NOT NULL DEFAULT 5000, cash INTEGER NOT NULL DEFAULT 0,
        trophies INTEGER NOT NULL DEFAULT 0, champion_count INTEGER NOT NULL DEFAULT 0, is_gm INTEGER NOT NULL DEFAULT 0,
        banned INTEGER NOT NULL DEFAULT 0, ban_reason TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL,
        last_login REAL NOT NULL DEFAULT 0, extra_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE TABLE characters(
        char_id INTEGER PRIMARY KEY, account TEXT NOT NULL, slot INTEGER NOT NULL,
        name TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 1, char_type INTEGER NOT NULL DEFAULT 1,
        face INTEGER NOT NULL DEFAULT 0, height INTEGER NOT NULL DEFAULT 180, position INTEGER NOT NULL DEFAULT 0,
        items_json TEXT NOT NULL DEFAULT '[]', extra_json TEXT NOT NULL DEFAULT '{}', UNIQUE(account,slot)
      );
      INSERT INTO accounts(name,uid,created_at) VALUES('Straße',1001,1.0),('STRASSE',1002,1.0);
    `);
    raw.close();
    const store = new AccountStore(path);
    expect(() => store.open()).toThrow(/colliding names/);
    const verify = new Database(path, { readonly: true });
    expect((verify.query("SELECT value FROM meta WHERE key='schema_version'").get() as { value: number }).value).toBe(1);
    expect(verify.query("SELECT name FROM accounts ORDER BY uid").all()).toHaveLength(2);
    verify.close();
  });
});

async function awaitLogin(store: AccountStore, name: string, password: string) {
  const result = await store.authenticateFresh(name, password, { mode: "register", iterations: 1000 });
  if (!result.ok) throw new Error(`login failed: ${result.code}`);
  return result.account;
}
