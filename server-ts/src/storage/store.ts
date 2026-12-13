import { randomBytes } from "node:crypto";
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { Database } from "bun:sqlite";
import type { AuthMode } from "../auth/types.ts";
import { hashPassword, verifyPassword, DEFAULT_PBKDF2_ITERATIONS } from "../auth/password.ts";
import { DEFAULT_AUTH_KDF_CONCURRENCY, MAX_AUTH_KDF_CONCURRENCY } from "../resource-limits.ts";
import { unicodeCaseFold } from "../unicode-casefold.ts";
import { decodeCp950, encodeCp950, encodeCp950Strict, passwordBytes, truncateCp950Text } from "../protocol/binary.ts";
import { MAX_CURRENCY_I32 } from "../protocol/packets.ts";
import { CHARACTER_V2_COLUMNS, INITIAL_ACCOUNT_UID, INITIAL_ITEM_UID, SCHEMA_SQL, SCHEMA_VERSION } from "./schema.ts";
import {
  DEFAULT_CHAR_HEIGHT_CM,
  DEFAULT_CHAR_POSITION,
  DEFAULT_CHAR_TYPE,
  defaultStarterItems,
  validateStarterTemplate,
} from "./starter-template.ts";

const DB_TIMEOUT_MS = 10_000;
const DB_FILE_MODE = 0o600;
const DEFAULT_CHAR_NAME = "TestPlayer";
const DEFAULT_BAN_REASON = "帳號已停權，請聯繫管理員。";
const RESERVED_ACCOUNT_PREFIXES = ["guest"];
const RESERVED_NAMES = new Set(["system", "unknown"]);
const FORBIDDEN_NAME_CHARS = new Set("/\\:*?\"<>|");

export type { AuthMode } from "../auth/types.ts";

export interface StoredCharacter {
  charId: number;
  slot: number;
  name: string;
  level: number;
  charType: number;
  face: number;
  height: number;
  position: number;
  items: number[];
  bp: number;
  sp: number;
}

export interface AccountRecord {
  account: string;
  accountKey: string;
  uid: number;
  ticket: string;
  isGm: boolean;
  banned: boolean;
  banReason: string;
  trophies: number;
  selectedChar: number;
  characters: StoredCharacter[];
}

export type AuthenticationResult =
  | { ok: true; account: AccountRecord; sessionToken: string }
  | { ok: false; code: -3 | -50; message?: string };

interface StarterCharacterOptions {
  autoCreateCharacter?: boolean;
  initialBp?: number;
  initialSp?: number;
  defaultCharacterName?: string;
  defaultCharacterType?: number;
  defaultCharacterPosition?: number;
  defaultCharacterHeight?: number;
}

interface AccountRow {
  name: string;
  uid: number;
  ticket: string;
  pw_salt: Uint8Array;
  pw_hash: Uint8Array;
  pw_iters: number;
  selected_char: number;
  points: number;
  cash: number;
  trophies: number;
  is_gm: number;
  banned: number;
  ban_reason: string;
}

interface CharacterRow {
  char_id: number;
  account: string;
  slot: number;
  name: string;
  level: number;
  char_type: number;
  face: number;
  height: number;
  position: number;
  items_json: string;
  bp: number;
  sp: number;
}

interface IdentityRow {
  rowid: number;
  name: string;
  name_key?: string;
}

interface LegacyOwnerRow {
  rowid: number;
  account: string;
  slot: number;
}

class Semaphore {
  private active = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(private readonly limit: number) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_AUTH_KDF_CONCURRENCY) {
      throw new Error(`KDF concurrency must be in 1..${MAX_AUTH_KDF_CONCURRENCY}`);
    }
  }

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.active < this.limit) this.active += 1;
    else await new Promise<void>((resolveWaiter) => this.waiters.push(resolveWaiter));
    try {
      return await work();
    } finally {
      const next = this.waiters.shift();
      if (next !== undefined) next();
      else this.active -= 1;
    }
  }
}

class KeyedMutex {
  private readonly locks = new Map<string, { tail: Promise<void>; users: number }>();

  async run<T>(key: string, work: () => Promise<T>): Promise<T> {
    let entry = this.locks.get(key);
    if (entry === undefined) {
      entry = { tail: Promise.resolve(), users: 0 };
      this.locks.set(key, entry);
    }
    entry.users += 1;
    const previous = entry.tail;
    let release!: () => void;
    entry.tail = new Promise<void>((resolveTail) => { release = resolveTail; });
    await previous;
    try {
      return await work();
    } finally {
      release();
      entry.users -= 1;
      if (entry.users === 0 && this.locks.get(key) === entry) this.locks.delete(key);
    }
  }
}

export function validateAccountName(name: string): string | null {
  if (!name || name !== name.trim()) return "account name must be non-empty and have no surrounding whitespace";
  if ([...name].some((char) => char.codePointAt(0)! < 0x20 || char.codePointAt(0) === 0x7f || /\s/u.test(char) || FORBIDDEN_NAME_CHARS.has(char))) {
    return "account name contains whitespace, a control character, or reserved punctuation";
  }
  let raw: Buffer;
  try {
    raw = encodeCp950Strict(name);
  } catch {
    return "account name contains characters not representable in CP950";
  }
  if (raw.length > 40) return "account name exceeds 40 CP950 bytes";
  const key = unicodeCaseFold(name);
  if (RESERVED_NAMES.has(key) || RESERVED_ACCOUNT_PREFIXES.some((prefix) => key.startsWith(prefix))) {
    return "account name uses a reserved prefix or name";
  }
  return null;
}

function secureFile(path: string, create: boolean): void {
  if (process.platform !== "linux" && process.platform !== "darwin" && process.platform !== "freebsd") return;
  const noFollow = constants.O_NOFOLLOW ?? 0;
  const nonBlock = constants.O_NONBLOCK ?? 0;
  let fd: number;
  if (create) {
    try {
      fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | noFollow, DB_FILE_MODE);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      fd = openSync(path, constants.O_RDONLY | noFollow | nonBlock);
    }
  } else {
    try {
      const st = lstatSync(path);
      if (!st.isFile()) throw new Error(`refusing non-regular SQLite file: ${path}`);
      fd = openSync(path, constants.O_RDONLY | noFollow | nonBlock);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`refusing non-regular SQLite file: ${path}`);
    fchmodSync(fd, DB_FILE_MODE);
  } finally {
    closeSync(fd);
  }
}

function secureSqliteFiles(path: string, createMain = false): void {
  secureFile(path, createMain);
  secureFile(`${path}-wal`, false);
  secureFile(`${path}-shm`, false);
}

function quoteIdentifier(value: string): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(value)) throw new Error(`unsafe SQLite identifier ${value}`);
  return `"${value}"`;
}

function tableColumns(db: Database, table: "accounts" | "characters"): Set<string> {
  const rows = db.query(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  return new Set(rows.map((row) => String(row.name)));
}

function casefoldIdentityRows(db: Database, table: "accounts" | "characters"): IdentityRow[] {
  const rows = db.query(`SELECT rowid, name FROM ${table} ORDER BY rowid`).all() as Array<{ rowid: number; name: unknown }>;
  const first = new Map<string, string>();
  const collisions = new Map<string, string[]>();
  const result: IdentityRow[] = [];
  for (const row of rows) {
    if (typeof row.name !== "string") throw new Error(`cannot enforce casefold uniqueness: ${table}.name is not TEXT`);
    const key = unicodeCaseFold(row.name);
    if (first.has(key)) {
      const names = collisions.get(key) ?? [first.get(key)!];
      names.push(row.name);
      collisions.set(key, names);
    } else first.set(key, row.name);
    result.push({ rowid: Number(row.rowid), name: row.name });
  }
  if (collisions.size) {
    const details = [...collisions.entries()].slice(0, 5).map(([key, names]) => `${JSON.stringify(key)}: ${JSON.stringify(names)}`).join("; ");
    throw new Error(`cannot enforce Unicode casefold uniqueness for ${table}.name; colliding names: ${details}`);
  }
  return result;
}

function hasNoCaseCollation(db: Database): boolean {
  const rows = db.query("SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('accounts','characters')").all() as Array<{ name: string; sql: string | null }>;
  if (rows.length < 2) return false;
  return rows.some((row) => !(row.sql ?? "").toUpperCase().includes("COLLATE NOCASE"));
}

function createNameKeyTriggers(db: Database): void {
  for (const table of ["accounts", "characters"] as const) {
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS ${table}_name_key_ai
      AFTER INSERT ON ${table}
      BEGIN
        UPDATE ${table} SET name_key=unicode_casefold(NEW.name) WHERE rowid=NEW.rowid;
      END;
      CREATE TRIGGER IF NOT EXISTS ${table}_name_key_au
      AFTER UPDATE OF name ON ${table}
      WHEN NEW.name_key != unicode_casefold(NEW.name)
      BEGIN
        UPDATE ${table} SET name_key=unicode_casefold(NEW.name) WHERE rowid=NEW.rowid;
      END;
      CREATE TRIGGER IF NOT EXISTS ${table}_name_key_guard
      BEFORE UPDATE OF name_key ON ${table}
      WHEN NEW.name_key != unicode_casefold(NEW.name)
      BEGIN
        SELECT RAISE(ABORT, 'name_key must equal Unicode casefold(name)');
      END;
    `);
  }
}

function migrateSchema(db: Database, priorVersion: number): void {
  const rebuild = hasNoCaseCollation(db);
  if (rebuild) db.exec("PRAGMA foreign_keys = OFF");
  try {
    db.transaction(() => {
      // Refuse casefold collisions before touching identity tables; never merge or reassign rows.
      casefoldIdentityRows(db, "accounts");
      casefoldIdentityRows(db, "characters");

      if (rebuild) {
        const oldAccounts = [...tableColumns(db, "accounts")];
        const oldCharacters = [...tableColumns(db, "characters")];
        db.exec("ALTER TABLE characters RENAME TO characters_v1");
        db.exec("ALTER TABLE accounts RENAME TO accounts_v1");
        db.exec(SCHEMA_SQL);
        const accountTarget = tableColumns(db, "accounts");
        const characterTarget = tableColumns(db, "characters");
        const accountCopy = oldAccounts.filter((column) => accountTarget.has(column) && column !== "name_key");
        const characterCopy = oldCharacters.filter((column) => characterTarget.has(column) && column !== "name_key");
        if (!accountCopy.includes("name") || !characterCopy.includes("name")) {
          throw new Error("cannot migrate identity tables without TEXT name columns");
        }
        const accountList = accountCopy.map(quoteIdentifier).join(", ");
        const characterList = characterCopy.map(quoteIdentifier).join(", ");
        db.exec(`INSERT INTO accounts(${accountList}, name_key) SELECT ${accountList}, unicode_casefold(name) FROM accounts_v1`);
        db.exec(`INSERT INTO characters(${characterList}, name_key) SELECT ${characterList}, unicode_casefold(name) FROM characters_v1`);
        db.exec("DROP TABLE characters_v1; DROP TABLE accounts_v1;");
      }

      let columns = tableColumns(db, "characters");
      for (const [column, declaration] of CHARACTER_V2_COLUMNS) {
        if (!columns.has(column)) db.exec(`ALTER TABLE characters ADD COLUMN ${quoteIdentifier(column)} ${declaration}`);
      }
      let accountColumns = tableColumns(db, "accounts");
      columns = tableColumns(db, "characters");
      if (!accountColumns.has("name_key")) db.exec("ALTER TABLE accounts ADD COLUMN name_key TEXT NOT NULL DEFAULT ''");
      if (!columns.has("name_key")) db.exec("ALTER TABLE characters ADD COLUMN name_key TEXT NOT NULL DEFAULT ''");

      const accountRows = casefoldIdentityRows(db, "accounts");
      const characterRows = casefoldIdentityRows(db, "characters");
      const accountNames = new Map(accountRows.map((row) => [unicodeCaseFold(row.name), row.name]));
      const ownerRows = db.query("SELECT rowid, account, slot FROM characters ORDER BY rowid").all() as LegacyOwnerRow[];
      const ownerUpdates: Array<[string, number]> = [];
      const seenSlots = new Set<string>();
      for (const row of ownerRows) {
        if (typeof row.account !== "string") throw new Error("cannot migrate character with non-TEXT account owner");
        const ownerKey = unicodeCaseFold(row.account);
        const ownerName = accountNames.get(ownerKey);
        if (ownerName === undefined) throw new Error(`cannot migrate character row ${row.rowid}: account owner is missing`);
        const slotKey = `${ownerKey}\0${Number(row.slot)}`;
        if (seenSlots.has(slotKey)) throw new Error("cannot migrate characters: duplicate slot for one Unicode-casefold account");
        seenSlots.add(slotKey);
        if (row.account !== ownerName) ownerUpdates.push([ownerName, Number(row.rowid)]);
      }
      const updateOwner = db.query("UPDATE characters SET account=? WHERE rowid=?");
      for (const update of ownerUpdates) updateOwner.run(...update);

      const mismatchRows = new Map<"accounts" | "characters", Array<[string, number]>>([
        ["accounts", []], ["characters", []],
      ]);
      for (const [table, rows] of [["accounts", accountRows], ["characters", characterRows]] as const) {
        const select = db.query(`SELECT name_key FROM ${table} WHERE rowid=?`);
        for (const row of rows) {
          const stored = select.get(row.rowid) as { name_key: unknown } | null;
          const key = unicodeCaseFold(row.name);
          if (stored?.name_key !== key) mismatchRows.get(table)!.push([key, row.rowid]);
        }
      }
      if ([...mismatchRows.values()].some((rows) => rows.length > 0)) {
        for (const table of ["accounts", "characters"] as const) {
          db.exec(`DROP INDEX IF EXISTS idx_${table}_name_key`);
          db.exec(`DROP TRIGGER IF EXISTS ${table}_name_key_ai; DROP TRIGGER IF EXISTS ${table}_name_key_au; DROP TRIGGER IF EXISTS ${table}_name_key_guard;`);
          const update = db.query(`UPDATE ${table} SET name_key=? WHERE rowid=?`);
          for (const row of mismatchRows.get(table)!) update.run(...row);
        }
      }

      db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_name_key ON accounts(name_key)");
      db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_characters_name_key ON characters(name_key)");
      db.exec("CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account, slot)");
      createNameKeyTriggers(db);
      const fkErrors = db.query("PRAGMA foreign_key_check").all();
      if (fkErrors.length) throw new Error(`cannot migrate identity schema: foreign-key check failed (${fkErrors.length} row(s))`);

      db.query("INSERT INTO meta(key,value) VALUES ('schema_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(SCHEMA_VERSION);
      db.query("INSERT OR IGNORE INTO meta(key,value) VALUES ('next_uid',?)").run(INITIAL_ACCOUNT_UID);
      db.query("INSERT OR IGNORE INTO meta(key,value) VALUES ('next_char_id',1)").run();
      db.query("INSERT OR IGNORE INTO meta(key,value) VALUES ('next_item_uid',?)").run(INITIAL_ITEM_UID);
      db.query("UPDATE meta SET value=MAX(value,(SELECT COALESCE(MAX(uid)+1,?) FROM accounts)) WHERE key='next_uid'").run(INITIAL_ACCOUNT_UID);
      db.query("UPDATE meta SET value=MAX(value,(SELECT COALESCE(MAX(char_id)+1,1) FROM characters)) WHERE key='next_char_id'").run();
      db.query("UPDATE meta SET value=MAX(value,?) WHERE key='next_item_uid'").run(INITIAL_ITEM_UID);
    }).immediate();
  } catch (error) {
    // Keep the database version visible to diagnostics; the surrounding IMMEDIATE transaction rolls back.
    throw new Error(`schema migration from v${priorVersion} to v${SCHEMA_VERSION} failed: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
  } finally {
    if (rebuild) db.exec("PRAGMA foreign_keys = ON");
  }
}

function parseItems(json: string, charId: number): number[] {
  let value: unknown;
  try { value = JSON.parse(json || "[]") as unknown; }
  catch (error) { throw new Error(`character #${charId} has invalid items_json`, { cause: error }); }
  if (!Array.isArray(value) || value.some((item) => !Number.isSafeInteger(item) || item < 0)) {
    throw new Error(`character #${charId} has non-integer item IDs in items_json`);
  }
  return value as number[];
}

function mapAccountRow(row: AccountRow, characters: StoredCharacter[]): AccountRecord {
  const key = unicodeCaseFold(row.name);
  return {
    account: row.name,
    accountKey: key,
    uid: Number(row.uid),
    ticket: String(row.ticket ?? ""),
    isGm: Number(row.is_gm) === 1,
    banned: Number(row.banned) === 1,
    banReason: String(row.ban_reason ?? ""),
    trophies: Number(row.trophies ?? 0),
    selectedChar: Number(row.selected_char ?? 0),
    characters,
  };
}

export interface AccountStoreOptions {
  authKdfConcurrency?: number;
}

/**
 * SQLite schema v3, Unicode casefold identity keys, PBKDF2-HMAC-SHA256 and immediate writes.
 * Gameplay transactions are added in later port stages; authentication and starter-account
 * creation already commit atomically here.
 */
export class AccountStore {
  readonly path: string;
  private db: Database | null = null;
  private readonly locks = new KeyedMutex();
  private readonly kdf: Semaphore;

  constructor(path: string, options: AccountStoreOptions = {}) {
    this.path = path;
    this.kdf = new Semaphore(options.authKdfConcurrency ?? DEFAULT_AUTH_KDF_CONCURRENCY);
  }

  get isOpen(): boolean { return this.db !== null; }
  get schemaVersion(): number { return SCHEMA_VERSION; }

  open(): void {
    if (this.db !== null) return;
    let dbPath = this.path;
    if (dbPath !== ":memory:" && dbPath !== "") {
      dbPath = resolve(dbPath);
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
      secureSqliteFiles(dbPath, true);
    }
    const db = new Database(dbPath || ":memory:", { create: true, readwrite: true, strict: true });
    try {
      db.function("unicode_casefold", (value: string) => {
        if (typeof value !== "string") throw new TypeError("identity name must be TEXT");
        return unicodeCaseFold(value);
      });
      db.exec("PRAGMA foreign_keys = ON");
      db.exec(`PRAGMA busy_timeout = ${DB_TIMEOUT_MS}`);
      if (dbPath !== ":memory:") {
        db.exec("PRAGMA journal_mode = WAL");
        db.exec("PRAGMA synchronous = NORMAL");
        secureSqliteFiles(dbPath);
      }
      db.exec(SCHEMA_SQL);
      const versionRow = db.query("SELECT value FROM meta WHERE key='schema_version'").get() as { value: number } | null;
      const version = versionRow === null ? SCHEMA_VERSION : Number(versionRow.value);
      if (version > SCHEMA_VERSION) throw new Error(`database schema v${version} is newer than supported v${SCHEMA_VERSION}`);
      if (version < 0) throw new Error(`invalid database schema version ${version}`);
      migrateSchema(db, version);
      if (dbPath !== ":memory:") secureSqliteFiles(dbPath);
      this.db = db;
    } catch (error) {
      db.close(true);
      throw error;
    }
  }

  close(): void {
    if (this.db === null) return;
    if (this.path !== ":memory:" && this.path !== "") {
      try { this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)"); } catch { /* best-effort shutdown checkpoint */ }
    }
    this.db.close(true);
    this.db = null;
  }

  /** Execute a caller-supplied multi-statement write under BEGIN IMMEDIATE. */
  runImmediate<T>(work: (db: Database) => T): T {
    const db = this.requireDb();
    return db.transaction(() => work(db)).immediate();
  }

  getAccount(name: string): AccountRecord | null {
    const key = unicodeCaseFold(name);
    const row = this.requireDb().query("SELECT * FROM accounts WHERE name_key=?").get(key) as AccountRow | null;
    return row === null ? null : this.readAccount(row);
  }

  /** Apply the Python startup policy to persisted accounts that still have no character. */
  ensureExistingStarterCharacters(options: StarterCharacterOptions = {}): number {
    const initialBp = normalizeCurrency(options.initialBp ?? 5000, "initial BP");
    const initialSp = normalizeCurrency(options.initialSp ?? 0, "initial SP");
    const starterTemplate = validateStarterTemplate(
      options.defaultCharacterType ?? DEFAULT_CHAR_TYPE,
      options.defaultCharacterPosition ?? DEFAULT_CHAR_POSITION,
      options.defaultCharacterHeight ?? DEFAULT_CHAR_HEIGHT_CM,
    );
    const starterItems = defaultStarterItems(starterTemplate.charType);
    if (options.autoCreateCharacter === false) return 0;

    const db = this.requireDb();
    const accounts = db.query("SELECT name,name_key FROM accounts ORDER BY uid")
      .all() as Array<{ name: string; name_key: string }>;
    let createdCount = 0;
    for (const account of accounts) {
      const created = this.runImmediate((transaction) => {
        if (transaction.query("SELECT 1 AS found FROM characters WHERE account=? LIMIT 1")
          .get(account.name) !== null) return false;
        const current = transaction.query("SELECT name FROM accounts WHERE name_key=?")
          .get(account.name_key) as { name: string } | null;
        if (current === null) return false;

        const charName = this.uniqueStarterName(
          transaction,
          options.defaultCharacterName ?? DEFAULT_CHAR_NAME,
        );
        this.insertStarterCharacter(
          transaction,
          current.name,
          charName,
          starterTemplate,
          starterItems,
          initialBp,
          initialSp,
          Date.now() / 1000,
        );
        transaction.query(
          "UPDATE accounts SET selected_char=0,points=?,cash=? WHERE name_key=?",
        ).run(initialBp, initialSp, account.name_key);
        return true;
      });
      if (created) createdCount += 1;
    }
    return createdCount;
  }

  async authenticateFresh(
    name: string,
    password: string,
    options: { mode: AuthMode; iterations?: number } & StarterCharacterOptions,
  ): Promise<AuthenticationResult> {
    const key = unicodeCaseFold(name);
    return this.locks.run(key, async () => {
      const db = this.requireDb();
      const existing = db.query("SELECT * FROM accounts WHERE name_key=?").get(key) as AccountRow | null;
      if (existing !== null) return this.authenticateExisting(existing, password, options);
      if (validateAccountName(name) !== null) return { ok: false, code: -3 };
      if (options.mode === "strict") return { ok: false, code: -3 };

      let credential: { salt: Uint8Array; digest: Uint8Array; iterations: number } = { salt: new Uint8Array(0), digest: new Uint8Array(0), iterations: 0 };
      if (options.mode === "register") {
        let raw: Buffer;
        try { raw = passwordBytes(password); } catch { return { ok: false, code: -3 }; }
        if (raw.length === 0) return { ok: false, code: -3 };
        try {
          credential = await this.kdf.run(() => hashPassword(password, { iterations: options.iterations ?? DEFAULT_PBKDF2_ITERATIONS }));
        } catch { return { ok: false, code: -3 }; }
      }

      const ticket = randomHex(18);
      const created = this.createAccount(name, key, ticket, credential, options);
      if (!created) {
        const raced = db.query("SELECT * FROM accounts WHERE name_key=?").get(key) as AccountRow | null;
        if (raced === null) return { ok: false, code: -3 };
        return this.authenticateExisting(raced, password, options);
      }
      const account = this.getAccount(name);
      if (account === null) throw new Error("new account disappeared after atomic creation");
      return { ok: true, account, sessionToken: randomHex(10) };
    });
  }

  async setPassword(name: string, password: string, iterations = DEFAULT_PBKDF2_ITERATIONS): Promise<boolean> {
    const key = unicodeCaseFold(name);
    return this.locks.run(key, async () => {
      const hash = await this.kdf.run(() => hashPassword(password, { iterations }));
      return this.runImmediate((db) => db.query("UPDATE accounts SET pw_salt=?,pw_hash=?,pw_iters=? WHERE name_key=?")
        .run(hash.salt, hash.digest, hash.iterations, key).changes > 0);
    });
  }

  setBan(name: string, banned: boolean, reason = ""): boolean {
    if (banned && (!reason || reason.includes("\0"))) throw new Error("ban reason must be non-empty and NUL-free");
    return this.runImmediate((db) => db.query("UPDATE accounts SET banned=?,ban_reason=? WHERE name_key=?")
      .run(banned ? 1 : 0, banned ? reason : "", unicodeCaseFold(name)).changes > 0);
  }

  setGm(name: string, isGm: boolean): boolean {
    return this.runImmediate((db) => db.query("UPDATE accounts SET is_gm=? WHERE name_key=?")
      .run(isGm ? 1 : 0, unicodeCaseFold(name)).changes > 0);
  }

  private async authenticateExisting(
    row: AccountRow,
    password: string,
    options: { mode: AuthMode; iterations?: number } & StarterCharacterOptions,
  ): Promise<AuthenticationResult> {
    if (Number(row.banned) === 1) return { ok: false, code: -50, message: row.ban_reason || DEFAULT_BAN_REASON };
    let credential: Awaited<ReturnType<typeof hashPassword>> | null = null;
    if (options.mode !== "open") {
      let raw: Buffer;
      try { raw = passwordBytes(password); } catch { return { ok: false, code: -3 }; }
      if (raw.length === 0) return { ok: false, code: -3 };
      const salt = Buffer.from(row.pw_salt ?? []);
      const digest = Buffer.from(row.pw_hash ?? []);
      if (digest.length > 0) {
        const valid = await this.kdf.run(() => verifyPassword(password, salt, digest, Number(row.pw_iters)));
        if (!valid) return { ok: false, code: -3 };
      } else {
        if (options.mode === "strict") return { ok: false, code: -3 };
        try { credential = await this.kdf.run(() => hashPassword(password, { iterations: options.iterations ?? DEFAULT_PBKDF2_ITERATIONS })); }
        catch { return { ok: false, code: -3 }; }
      }
    }

    const nextTicket = randomHex(18);
    const now = Date.now() / 1000;
    const key = unicodeCaseFold(row.name);
    let credentialBound = false;
    if (credential !== null) {
      credentialBound = this.runImmediate((db) => db.query(
        "UPDATE accounts SET pw_salt=?,pw_hash=?,pw_iters=?,ticket=?,last_login=? WHERE name_key=? AND length(pw_hash)=0",
      ).run(credential.salt, credential.digest, credential.iterations, nextTicket, now, key).changes > 0);
    }

    // Another server process may have bound this passwordless row first. Verify the committed
    // hash before rotating its bearer ticket or granting a session.
    const refreshedBeforeTicket = this.requireDb().query("SELECT * FROM accounts WHERE name_key=?").get(key) as AccountRow | null;
    if (refreshedBeforeTicket === null) return { ok: false, code: -3 };
    if (credential !== null && !credentialBound) {
      const accepted = await this.kdf.run(() => verifyPassword(password, refreshedBeforeTicket.pw_salt, refreshedBeforeTicket.pw_hash, Number(refreshedBeforeTicket.pw_iters)));
      if (!accepted) return { ok: false, code: -3 };
    }
    if (!credentialBound) {
      this.runImmediate((db) => db.query("UPDATE accounts SET ticket=?,last_login=? WHERE name_key=?")
        .run(nextTicket, now, key));
    }
    const refreshed = this.requireDb().query("SELECT * FROM accounts WHERE name_key=?").get(key) as AccountRow | null;
    if (refreshed === null) return { ok: false, code: -3 };
    const account = this.readAccount(refreshed);
    return { ok: true, account, sessionToken: randomHex(10) };
  }

  private createAccount(
    name: string,
    key: string,
    ticket: string,
    credential: { salt: Uint8Array; digest: Uint8Array; iterations: number },
    options: StarterCharacterOptions,
  ): boolean {
    const db = this.requireDb();
    const now = Date.now() / 1000;
    const initialBp = normalizeCurrency(options.initialBp ?? 5000, "initial BP");
    const initialSp = normalizeCurrency(options.initialSp ?? 0, "initial SP");
    const starterTemplate = validateStarterTemplate(
      options.defaultCharacterType ?? DEFAULT_CHAR_TYPE,
      options.defaultCharacterPosition ?? DEFAULT_CHAR_POSITION,
      options.defaultCharacterHeight ?? DEFAULT_CHAR_HEIGHT_CM,
    );
    const starterItems = defaultStarterItems(starterTemplate.charType);
    return db.transaction(() => {
      if (db.query("SELECT 1 AS found FROM accounts WHERE name_key=?").get(key) !== null) return false;
      const uid = reserveCounter(db, "next_uid", INITIAL_ACCOUNT_UID,
        "SELECT COALESCE(MAX(uid)+1,?) AS floor FROM accounts", INITIAL_ACCOUNT_UID);
      const charName = options.autoCreateCharacter === false
        ? null
        : this.uniqueStarterName(db, options.defaultCharacterName ?? DEFAULT_CHAR_NAME);
      db.query(`INSERT INTO accounts(
        name,name_key,uid,ticket,pw_salt,pw_hash,pw_iters,selected_char,points,cash,
        trophies,champion_count,is_gm,banned,ban_reason,created_at,last_login
      ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        name, key, uid, ticket, credential.salt, credential.digest, credential.iterations,
        0, initialBp, initialSp, 0, 0, 0, 0, "", now, now,
      );
      if (charName !== null) {
        this.insertStarterCharacter(
          db, name, charName, starterTemplate, starterItems, initialBp, initialSp, now,
        );
      }
      return true;
    }).immediate();
  }

  private insertStarterCharacter(
    db: Database,
    account: string,
    charName: string,
    starterTemplate: { charType: number; position: number; heightCm: number },
    starterItems: readonly number[],
    initialBp: number,
    initialSp: number,
    now: number,
  ): void {
    const charId = reserveCounter(db, "next_char_id", 1,
      "SELECT COALESCE(MAX(char_id)+1,1) AS floor FROM characters");
    const itemUids = starterItems.map(() => reserveCounter(db, "next_item_uid", INITIAL_ITEM_UID));
    const owned = starterItems.map((code, index) => [code, itemUids[index]!, 1, 0, Math.floor(now), 0]);
    db.query(`INSERT INTO characters(
      char_id,account,slot,name,name_key,level,char_type,face,height,position,items_json,
      bp,sp,owned_items_json,learned_skills_json,equipped_skills_json,stat_totals_json,stats22_json
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      charId, account, 0, charName, unicodeCaseFold(charName), 1, starterTemplate.charType, 0,
      starterTemplate.heightCm, starterTemplate.position,
      JSON.stringify(starterItems), initialBp, initialSp, JSON.stringify(owned),
      "[]", "[]", "[]", "[]",
    );
  }

  private uniqueStarterName(db: Database, baseInput: string): string {
    const base = truncateCp950Text(baseInput, 14) || "Player";
    const exists = (name: string): boolean => db.query("SELECT 1 AS found FROM characters WHERE name_key=?").get(unicodeCaseFold(name)) !== null;
    if (!exists(base)) return base;
    const baseBytes = encodeCp950(base);
    for (let suffix = 2; suffix < 1000; suffix += 1) {
      const tail = String(suffix);
      const candidate = truncateCp950Text(decodeCp950(baseBytes), 14 - tail.length) + tail;
      if (!exists(candidate)) return candidate;
    }
    const fallback = truncateCp950Text(`Plr${this.peekNextUid(db)}`, 14);
    if (!exists(fallback)) return fallback;
    for (let suffix = 2; suffix < 1000; suffix += 1) {
      const tail = String(suffix);
      const candidate = truncateCp950Text(fallback, 14 - tail.length) + tail;
      if (!exists(candidate)) return candidate;
    }
    throw new Error("could not allocate a unique starter character name");
  }

  private peekNextUid(db: Database): number {
    const row = db.query("SELECT value FROM meta WHERE key='next_uid'").get() as { value: number } | null;
    return Math.max(INITIAL_ACCOUNT_UID, Number(row?.value ?? INITIAL_ACCOUNT_UID));
  }

  private readAccount(row: AccountRow): AccountRecord {
    const chars = this.requireDb().query("SELECT char_id,account,slot,name,level,char_type,face,height,position,items_json,bp,sp FROM characters WHERE account=? ORDER BY slot")
      .all(row.name) as CharacterRow[];
    const characters = chars.map((character) => ({
      charId: Number(character.char_id),
      slot: Number(character.slot),
      name: String(character.name),
      level: Number(character.level),
      charType: Number(character.char_type),
      face: Number(character.face),
      height: Number(character.height),
      position: Number(character.position),
      items: parseItems(String(character.items_json), Number(character.char_id)),
      bp: normalizeCurrency(Number(character.bp), `character #${character.char_id} BP`),
      sp: normalizeCurrency(Number(character.sp), `character #${character.char_id} SP`),
    }));
    return mapAccountRow(row, characters);
  }

  private requireDb(): Database {
    if (this.db === null) throw new Error("AccountStore is not open");
    return this.db;
  }
}

function reserveCounter(db: Database, key: string, floor: number, maxQuery?: string, ...maxArgs: number[]): number {
  const row = db.query("SELECT value FROM meta WHERE key=?").get(key) as { value: number } | null;
  let current = Math.max(floor, Number(row?.value ?? floor));
  if (maxQuery !== undefined) {
    const maximum = db.query(maxQuery).get(...maxArgs) as { floor: number } | null;
    current = Math.max(current, Number(maximum?.floor ?? floor));
  }
  db.query("INSERT INTO meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key, current + 1);
  return current;
}

function normalizeCurrency(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value > MAX_CURRENCY_I32) throw new Error(`${label} is outside signed-i32 currency range`);
  return Math.max(0, value);
}

function randomHex(bytes: number): string {
  return randomBytes(bytes).toString("hex").toUpperCase();
}
