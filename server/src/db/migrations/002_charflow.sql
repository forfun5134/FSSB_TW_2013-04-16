-- 002_charflow.sql — character-creation flow + pak-derived semantic data
-- (RE'd from FreeStyleU_DEVM.exe.c 2026-12-16: C2S 8036/S2C 8037/C2S 8038,
--  S2C 6013 gate; banned words from curse.pak/curse.txt; quest display defs
--  from mission.pak quest_title/quest_targetmode/quest_targettype TSVs.)

-- Banned-word filter for character names — S2C 8037 status2 code -3
-- (T_MSG_CHAR_044「角色名稱不可使用禁止語詞」).  Source: curse.pak →
-- curse.txt (661 Big5 lines, "bad<TAB>replacement"); seeded by
-- tools/seed_defs.py.
CREATE TABLE IF NOT EXISTS banned_words (
  word        TEXT PRIMARY KEY,   -- Big5 word as stored (lowercased on match)
  replacement TEXT NOT NULL DEFAULT ''
);

-- Quest display defs (mission.pak) — client-side keyed tables the server
-- mines when filling real quest payloads (15008/15014 [I] future work).
CREATE TABLE IF NOT EXISTS quest_titles (
  qkey  INTEGER PRIMARY KEY,      -- quest_title.txt QKey
  title TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quest_targetmodes (
  mode INTEGER PRIMARY KEY,       -- quest_targetmode.txt 1..8 (place enum)
  name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quest_targettypes (
  qtype    INTEGER PRIMARY KEY,   -- quest_targettype.txt type
  text     TEXT NOT NULL,         -- objective template (may contain %d)
  datatype INTEGER NOT NULL DEFAULT 0  -- 0 = fixed, 1 = %d counter
);
