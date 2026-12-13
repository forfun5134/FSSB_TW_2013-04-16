export const SCHEMA_VERSION = 3;
export const INITIAL_ACCOUNT_UID = 1001;
export const INITIAL_ITEM_UID = 100_000;

/** Mirrors server/storage.py::_SCHEMA (schema v3); this is the TS port, not a new schema. */
export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    name           TEXT PRIMARY KEY COLLATE NOCASE,
    name_key       TEXT NOT NULL DEFAULT '',
    uid            INTEGER NOT NULL UNIQUE,
    ticket         TEXT NOT NULL DEFAULT '',
    pw_salt        BLOB NOT NULL DEFAULT X'',
    pw_hash        BLOB NOT NULL DEFAULT X'',
    pw_iters       INTEGER NOT NULL DEFAULT 0,
    selected_char  INTEGER NOT NULL DEFAULT 0,
    points         INTEGER NOT NULL DEFAULT 5000,
    cash           INTEGER NOT NULL DEFAULT 0,
    trophies       INTEGER NOT NULL DEFAULT 0,
    champion_count INTEGER NOT NULL DEFAULT 0,
    is_gm          INTEGER NOT NULL DEFAULT 0,
    banned         INTEGER NOT NULL DEFAULT 0,
    ban_reason     TEXT NOT NULL DEFAULT '',
    created_at     REAL NOT NULL,
    last_login     REAL NOT NULL DEFAULT 0,
    extra_json     TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS characters (
    char_id    INTEGER PRIMARY KEY,
    account    TEXT NOT NULL COLLATE NOCASE REFERENCES accounts(name) ON DELETE CASCADE,
    slot       INTEGER NOT NULL,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name_key   TEXT NOT NULL DEFAULT '',
    level      INTEGER NOT NULL DEFAULT 1,
    char_type  INTEGER NOT NULL DEFAULT 1,
    face       INTEGER NOT NULL DEFAULT 0,
    height     INTEGER NOT NULL DEFAULT 180,
    position   INTEGER NOT NULL DEFAULT 0,
    items_json TEXT NOT NULL DEFAULT '[]',
    bp                INTEGER NOT NULL DEFAULT -1,
    sp                INTEGER NOT NULL DEFAULT -1,
    exp               INTEGER NOT NULL DEFAULT 0,
    wins              INTEGER NOT NULL DEFAULT 0,
    losses            INTEGER NOT NULL DEFAULT 0,
    season_wins       INTEGER NOT NULL DEFAULT 0,
    season_losses     INTEGER NOT NULL DEFAULT 0,
    season            INTEGER NOT NULL DEFAULT 1,
    season_points     INTEGER NOT NULL DEFAULT 0,
    play_time_sec     INTEGER NOT NULL DEFAULT 0,
    skin              INTEGER NOT NULL DEFAULT 0,
    extra_slots       INTEGER NOT NULL DEFAULT 0,
    owned_items_json  TEXT NOT NULL DEFAULT '[]',
    learned_skills_json  TEXT NOT NULL DEFAULT '[]',
    equipped_skills_json TEXT NOT NULL DEFAULT '[]',
    stat_totals_json  TEXT NOT NULL DEFAULT '[]',
    stats22_json      TEXT NOT NULL DEFAULT '[]',
    extra_json TEXT NOT NULL DEFAULT '{}',
    UNIQUE(account, slot)
);
CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account, slot);
`;

/** v1->v2 columns copied from the audited Python store migration. */
export const CHARACTER_V2_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ["bp", "INTEGER NOT NULL DEFAULT -1"],
  ["sp", "INTEGER NOT NULL DEFAULT -1"],
  ["exp", "INTEGER NOT NULL DEFAULT 0"],
  ["wins", "INTEGER NOT NULL DEFAULT 0"],
  ["losses", "INTEGER NOT NULL DEFAULT 0"],
  ["season_wins", "INTEGER NOT NULL DEFAULT 0"],
  ["season_losses", "INTEGER NOT NULL DEFAULT 0"],
  ["season", "INTEGER NOT NULL DEFAULT 1"],
  ["season_points", "INTEGER NOT NULL DEFAULT 0"],
  ["play_time_sec", "INTEGER NOT NULL DEFAULT 0"],
  ["skin", "INTEGER NOT NULL DEFAULT 0"],
  ["extra_slots", "INTEGER NOT NULL DEFAULT 0"],
  ["owned_items_json", "TEXT NOT NULL DEFAULT '[]'"],
  ["learned_skills_json", "TEXT NOT NULL DEFAULT '[]'"],
  ["equipped_skills_json", "TEXT NOT NULL DEFAULT '[]'"],
  ["stat_totals_json", "TEXT NOT NULL DEFAULT '[]'"],
  ["stats22_json", "TEXT NOT NULL DEFAULT '[]'"],
];
