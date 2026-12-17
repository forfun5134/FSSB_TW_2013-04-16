-- 005_specialchar.sql — special-character band (docs/11 §9 gap7, wave 2026-12-17).
--
-- Seeded from specialcharacter_info.pak by tools/seed_defs.py:
--   characterstring.bml  <FaceID>↔<CharacterName>  → face_id / char_id
--   special_text.txt     CharID/CharName/TEXT1/TEXT2 (Big5)
--   teamstring.bml       TeamID↔TeamName           → special_teams  (8717)
--   groupstring.bml      GroupID↔GroupName         → special_groups (8716 context)
--
-- face_id is the wire key: S2C 8052 record E@35 → client map[face_id]=char_id
-- (built from characterstring.bml by loader sub_B11540) → sp_text[CharID]
-- name/TEXT1 lookup (sub_5B8BF0/sub_66BBF0) — full chain RE'd 2026-12-17.

CREATE TABLE IF NOT EXISTS special_chars (
  face_id   INTEGER PRIMARY KEY,   -- characterstring.bml FaceID (9..)
  char_id   TEXT NOT NULL UNIQUE,  -- ASCII key: ALICE, FRANCIS, HOWL, …
  char_name TEXT NOT NULL,         -- Big5 display name (艾莉絲 …) — 6201 create name
  text1     TEXT NOT NULL DEFAULT '',
  text2     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS special_teams (
  team_id   INTEGER PRIMARY KEY,   -- teamstring.bml TeamID
  team_name TEXT NOT NULL          -- ASCII: Thunders, Knights, …
);

CREATE TABLE IF NOT EXISTS special_groups (
  group_id   INTEGER PRIMARY KEY,  -- groupstring.bml GroupID (1/15=SpecialCharacter …)
  group_name TEXT NOT NULL
);
