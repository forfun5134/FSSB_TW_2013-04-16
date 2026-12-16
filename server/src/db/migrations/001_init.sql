-- 001_init.sql — base schema (docs/08 §4)

CREATE TABLE IF NOT EXISTS server_meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS accounts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  login_id      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,           -- sha256(salt + pw), salt in flags
  status        INTEGER NOT NULL DEFAULT 0,  -- 0 = ok; nonzero → S2C 1501 error
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_login    TEXT,
  flags         TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS characters (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  INTEGER NOT NULL REFERENCES accounts(id),
  name        TEXT NOT NULL UNIQUE,
  slot        INTEGER NOT NULL DEFAULT 0,
  level       INTEGER NOT NULL DEFAULT 1,
  appearance  TEXT NOT NULL DEFAULT '{}',
  stats       TEXT NOT NULL DEFAULT '{}',
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account_id);

CREATE TABLE IF NOT EXISTS items (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  character_id  INTEGER NOT NULL REFERENCES characters(id),
  item_code     INTEGER NOT NULL,
  durability    INTEGER NOT NULL DEFAULT -1,
  expire_at     TEXT,
  UNIQUE (character_id, item_code)
);

CREATE TABLE IF NOT EXISTS skills (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  character_id  INTEGER NOT NULL REFERENCES characters(id),
  skill_no      INTEGER NOT NULL,
  kind          INTEGER NOT NULL DEFAULT 0,
  level         INTEGER NOT NULL DEFAULT 1,
  UNIQUE (character_id, skill_no)
);

CREATE TABLE IF NOT EXISTS match_history (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  room        TEXT,
  stage       INTEGER,
  teams       TEXT NOT NULL DEFAULT '[]',
  score       TEXT,
  started_at  TEXT,
  ended_at    TEXT
);

-- Display data seeded from text_data.pak (docs/07 §6) — M5.
CREATE TABLE IF NOT EXISTS item_defs (
  item_code INTEGER PRIMARY KEY,
  name      TEXT,
  raw       TEXT
);
CREATE TABLE IF NOT EXISTS skill_defs (
  skill_no INTEGER PRIMARY KEY,
  name     TEXT,
  raw      TEXT
);
