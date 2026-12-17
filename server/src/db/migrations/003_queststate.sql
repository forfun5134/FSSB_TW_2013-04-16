-- 003: quest state + money counters (quest wave, docs/11 §3/§9 gap4).
--
-- Money columns feed S2C 6011 head @51/@55 (sub_70D5E0 → profile+3912/+3916)
-- and S2C 15012 reward rows (sub_A6FAA0: type1 → +3912, type2 → +3916,
-- type4 → +3920).  Currency names [I]: display text pairs "點數 / 遊戲貨幣"
-- (T_INFO_DATA_404) and "點數 / 遊戲貨幣 / 獎盃" (T_INFO_DATA_502/503) —
-- type order 1/2/4 is proven by the client apply code, name mapping is not.
-- points default 15000 = T_MSG_ITEM_092 evidence ("創立時所獲得的15000點數").

ALTER TABLE characters ADD COLUMN points     INTEGER NOT NULL DEFAULT 15000;
ALTER TABLE characters ADD COLUMN game_money INTEGER NOT NULL DEFAULT 0;
ALTER TABLE characters ADD COLUMN trophy     INTEGER NOT NULL DEFAULT 0;

-- Per-character quest state (REAL-DB).  Identity = (key_a, key_b): the wire
-- key of C2S 15007/15009/15011 and S2C 15008/15010/15012; key_b is the
-- quest_title.txt QKey the client resolves titles with (sub_AD5040).
CREATE TABLE IF NOT EXISTS character_quests (
  char_id      INTEGER NOT NULL REFERENCES characters(id),
  key_a        INTEGER NOT NULL,
  key_b        INTEGER NOT NULL,
  status       INTEGER NOT NULL DEFAULT 0,  -- 0 active, 1 completed
  accepted_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
  completed_at INTEGER,
  PRIMARY KEY (char_id, key_a, key_b)
);

-- Quest definitions = server config (DERIVED — the real service's quest DB
-- is not in any pak; probed mission/npc/stage/script/ui_mission paks).
-- Titles/objectives TEXTS come from mission.pak client-side by QKey/QTargetType,
-- so the server only ships ids + counts.
CREATE TABLE IF NOT EXISTS quest_defs (
  key_a    INTEGER NOT NULL,          -- identity half (u16); constant 1 for the starter set
  key_b    INTEGER NOT NULL,          -- QKey → quest_titles (client title lookup)
  npc_id   INTEGER NOT NULL DEFAULT 0, -- offering NPC for 15013; 0 = global offer
  b_field  INTEGER NOT NULL DEFAULT 0, -- 15014 record u16@60 — likely place/mode [I]
  PRIMARY KEY (key_a, key_b)
);

-- 15014 m-rows / 15008 n1 rows (14 B on the wire: u16 target, u32 value,
-- f32 f1, f32 f2).  target = quest_targettype.txt QTargetType (text-aligned
-- mapping: qkey1↔tt1 完成新手教學, qkey2 封阻↔tt2 蓋火鍋, …).  f1/f2 =
-- progress pair [I]; 0/0 = honest fresh state.
CREATE TABLE IF NOT EXISTS quest_objectives (
  key_a  INTEGER NOT NULL,
  key_b  INTEGER NOT NULL,
  seq    INTEGER NOT NULL,
  target INTEGER NOT NULL,
  value  INTEGER NOT NULL DEFAULT 1,
  f1     REAL    NOT NULL DEFAULT 0,
  f2     REAL    NOT NULL DEFAULT 0,
  PRIMARY KEY (key_a, key_b, seq)
);

-- 15008 n2 rows / 15012 reward rows / 15014 k-rows (14 B: u16 rtype, u32 x,
-- u32 y, u32 amount).  rtype 1/2/4 → profile+3912/+3916/+3920 (client
-- applies amount>0 only).  x/y semantics UNVERIFIED-0 → 0.
CREATE TABLE IF NOT EXISTS quest_rewards (
  key_a  INTEGER NOT NULL,
  key_b  INTEGER NOT NULL,
  seq    INTEGER NOT NULL,
  rtype  INTEGER NOT NULL,
  x      INTEGER NOT NULL DEFAULT 0,
  y      INTEGER NOT NULL DEFAULT 0,
  amount INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key_a, key_b, seq)
);

-- DERIVED starter set: 8 beginner quests (qkey1..8 from quest_title.txt),
-- global offer (npc_id 0 — per-NPC assignment not derivable from assets),
-- mode = quest_targetmode place (新手教學→4, 封阻訓練→2, 比賽訓練→5) [I] as
-- b_field; one objective (text-aligned QTargetType) + points reward each.
INSERT OR IGNORE INTO quest_defs (key_a, key_b, npc_id, b_field) VALUES
  (1, 1, 0, 4), (1, 2, 0, 2), (1, 3, 0, 5), (1, 4, 0, 5),
  (1, 5, 0, 5), (1, 6, 0, 5), (1, 7, 0, 5), (1, 8, 0, 5);
INSERT OR IGNORE INTO quest_objectives (key_a, key_b, seq, target, value) VALUES
  (1, 1, 0, 1, 1), (1, 2, 0, 2, 1), (1, 3, 0, 3, 1), (1, 4, 0, 4, 1),
  (1, 5, 0, 5, 1), (1, 6, 0, 6, 1), (1, 7, 0, 7, 1), (1, 8, 0, 8, 1);
INSERT OR IGNORE INTO quest_rewards (key_a, key_b, seq, rtype, amount) VALUES
  (1, 1, 0, 1, 1000), (1, 2, 0, 1, 500), (1, 3, 0, 1, 500), (1, 4, 0, 1, 500),
  (1, 5, 0, 1, 500), (1, 6, 0, 1, 500), (1, 7, 0, 1, 500), (1, 8, 0, 1, 500);
