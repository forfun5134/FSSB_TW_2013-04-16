-- 004: per-character inventory + skills (inventory/skill fill wave).
--
-- 6066 (MyItemShop list, sub_749330) and 6114/6116 (MySkillShop equipped/
-- pool lists, sub_75F860/sub_762260) need real owned rows.  No pak carries
-- a per-character ownership source → starters are DERIVED config [I]:
--   items  100401 基本運動髮型, 310001 基本款無袖背心, 400001 短褲,
--          510301 運動鞋1   (itemshop.txt "basic" items, amount 1)
--   skills (kind 2 from skillshop.txt): skill_no 0 投籃假動作 EQUIPPED,
--          skill_no 1 後仰跳投 unequipped pool.
-- kind/skill_no are REAL (skillshop.txt → skill_defs); the *choice* of
-- starters is DERIVED (real service's starting loadout not derivable).

CREATE TABLE IF NOT EXISTS character_items (
  char_id   INTEGER NOT NULL REFERENCES characters(id),
  item_code INTEGER NOT NULL,          -- itemshop.txt code (client resolves name/icon)
  amount    INTEGER NOT NULL DEFAULT 1,
  sort      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (char_id, item_code)
);

CREATE TABLE IF NOT EXISTS character_skills (
  char_id  INTEGER NOT NULL REFERENCES characters(id),
  kind     INTEGER NOT NULL,           -- skillshop.txt Kind (1 = training table, else "no+kind" key)
  skill_no INTEGER NOT NULL,           -- skillshop.txt SkillNo
  equipped INTEGER NOT NULL DEFAULT 0, -- 1 = in the equipped list (6114), 0 = pool (6116)
  PRIMARY KEY (char_id, kind, skill_no)
);

-- Backfill existing characters with the starter loadout (idempotent).
INSERT OR IGNORE INTO character_items (char_id, item_code, amount, sort)
SELECT c.id, s.item_code, 1, s.sort
FROM characters c
JOIN (SELECT 100401 AS item_code, 0 AS sort
      UNION ALL SELECT 310001, 1
      UNION ALL SELECT 400001, 2
      UNION ALL SELECT 510301, 3) s;

INSERT OR IGNORE INTO character_skills (char_id, kind, skill_no, equipped)
SELECT c.id, 2, s.skill_no, s.equipped
FROM characters c
JOIN (SELECT 0 AS skill_no, 1 AS equipped
      UNION ALL SELECT 1, 0) s;
