/**
 * Quest/mission C2S handlers — docs/09 §3, docs/08 §7.
 *
 * Pairs (bodies RE-confirmed 2026-12-17, see proto/quest.ts header):
 *   15007 [u16 keyA][u32 keyB][u32] (accept)  → 15010 [0][keyA][keyB]
 *   15011 [u16 keyA][u32 keyB][u32] (complete) → 15012 [status][keyA][keyB][0][n×rows]
 *   15009 [u16 keyA][u32 keyB] (query)         → 15008 state (defs rows)
 *   15013 [u32 npcId] (list)                   → 15014 records (defs − taken)
 *   15017 [u16][u32]                           → 15016 update-empty
 *   15004 (empty, room-state refresh)          → 15014 (last requested npc)
 *   15015 [u32] state echo                     → no reply (fire-and-forget)
 *   15018/15019/15020 debug                    → ignored + log (15021 echo is
 *                                               client-side console only)
 *
 * State: migration 003 — character_quests (per-char status), quest_defs /
 * quest_objectives / quest_rewards (DERIVED config; texts resolve
 * client-side from mission.pak by QKey/QTargetType).  Completion is trusted
 * from the client (15011) — no server-side objective progress source exists
 * yet [I]; rewards are applied server-side to characters.points/game_money/
 * trophy so 6011 and the next 15012 stay consistent.
 */

import type { Db } from "../db/sqlite";
import { logger } from "../logger";
import {
  build15008State,
  build15010Accepted,
  build15012Rewards,
  buildQuestNpcList,
  buildQuestNpcListEmpty,
  buildQuestUpdateEmpty,
  type QuestNpcRow,
  type QuestObjectiveRow,
  type QuestRewardRow,
} from "../proto/quest";
import { registerConnAHandler } from "./registry";
import type { Connection } from "../net/connection";

const log = logger("quest");

interface QuestDef {
  key_a: number;
  key_b: number;
  npc_id: number;
  b_field: number;
}
interface ObjRow {
  target: number;
  value: number;
  f1: number;
  f2: number;
}
interface RewRow {
  rtype: number;
  x: number;
  y: number;
  amount: number;
}
interface CharRow {
  id: number;
  points: number;
  game_money: number;
  trophy: number;
}

function u16(b: Uint8Array, off: number): number {
  return b[off]! | (b[off + 1]! << 8);
}
function u32(b: Uint8Array, off: number): number {
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

/** Register the quest family on conn-A (called from startServer). */
export function registerQuestHandlers(opts: { db: Db }): void {
  const { db } = opts;

  const defOf = (keyA: number, keyB: number): QuestDef | undefined =>
    db.query("SELECT key_a, key_b, npc_id, b_field FROM quest_defs WHERE key_a = ? AND key_b = ?").get(keyA, keyB) as
      | QuestDef
      | undefined;

  const objectivesOf = (keyA: number, keyB: number): ObjRow[] =>
    db
      .query(
        "SELECT target, value, f1, f2 FROM quest_objectives WHERE key_a = ? AND key_b = ? ORDER BY seq",
      )
      .all(keyA, keyB) as ObjRow[];

  const rewardsOf = (keyA: number, keyB: number): RewRow[] =>
    db
      .query("SELECT rtype, x, y, amount FROM quest_rewards WHERE key_a = ? AND key_b = ? ORDER BY seq")
      .all(keyA, keyB) as RewRow[];

  const questState = (charId: number, keyA: number, keyB: number): { status: number } | undefined =>
    db
      .query("SELECT status FROM character_quests WHERE char_id = ? AND key_a = ? AND key_b = ?")
      .get(charId, keyA, keyB) as { status: number } | undefined;

  /** 15014 rows: defs for the NPC (0 = global) minus quests this char took. */
  const offerRows = (conn: Connection, npcId: number): QuestNpcRow[] => {
    const defs = db
      .query(
        "SELECT key_a, key_b, npc_id, b_field FROM quest_defs WHERE npc_id = ? OR npc_id = 0 ORDER BY key_b",
      )
      .all(npcId) as QuestDef[];
    const rows: QuestNpcRow[] = [];
    for (const d of defs) {
      if (conn.charId !== undefined && questState(conn.charId, d.key_a, d.key_b)) continue; // accepted/completed
      rows.push({
        a: d.key_a,
        qkey: d.key_b,
        b: d.b_field,
        objectives: objectivesOf(d.key_a, d.key_b).map((o) => [o.target, o.value, o.f1, o.f2] as const),
        rewards: rewardsOf(d.key_a, d.key_b).map((r) => [r.rtype, r.x, r.y, r.amount] as const),
      });
    }
    return rows;
  };

  const sendList = (conn: Connection, npcId: number): void => {
    const rows = offerRows(conn, npcId);
    conn.send(15014, rows.length > 0 ? buildQuestNpcList(rows) : buildQuestNpcListEmpty());
    log.info(`${conn.remote} quest list npc=${npcId} → 15014 n=${rows.length}`);
  };

  // ---- accept: 15007 → persist active state + 15010 (client erases offer) ----
  registerConnAHandler(15007, (conn, _op, body) => {
    const keyA = body.length >= 2 ? u16(body, 0) : 0;
    const keyB = body.length >= 6 ? u32(body, 2) : 0;
    const def = defOf(keyA, keyB);
    if (def && conn.charId !== undefined) {
      const existing = questState(conn.charId, keyA, keyB);
      if (!existing) {
        db.query(
          "INSERT INTO character_quests (char_id, key_a, key_b, status) VALUES (?, ?, ?, 0)",
        ).run(conn.charId, keyA, keyB);
        log.info(`${conn.remote} quest ACCEPT (${keyA},${keyB}) → character_quests active`);
      } else {
        log.info(`${conn.remote} quest ACCEPT (${keyA},${keyB}) already status=${existing.status} (echo only)`);
      }
    } else if (!def) {
      log.info(`${conn.remote} quest ACCEPT unknown key (${keyA},${keyB >>> 0}) — echo only [I]`);
    } else {
      log.info(`${conn.remote} quest ACCEPT (${keyA},${keyB}) without bound char — no state persisted [I]`);
    }
    conn.send(15010, build15010Accepted(keyA, keyB));
  });

  // ---- complete/turn-in: 15011 → mark done + grant rewards + 15012 ----
  registerConnAHandler(15011, (conn, _op, body) => {
    const keyA = body.length >= 2 ? u16(body, 0) : 0;
    const keyB = body.length >= 6 ? u32(body, 2) : 0;
    const def = defOf(keyA, keyB);
    const state = conn.charId !== undefined ? questState(conn.charId, keyA, keyB) : undefined;
    if (!def || !state) {
      // no def or never accepted → client early-error path (status≠0 reads nothing)
      conn.send(15012, build15012Rewards(keyA, keyB, [], 1));
      log.info(`${conn.remote} quest COMPLETE (${keyA},${keyB >>> 0}) rejected (def=${!!def} state=${state?.status})`);
      return;
    }
    if (state.status === 1) {
      conn.send(15012, build15012Rewards(keyA, keyB, [], 1));
      log.info(`${conn.remote} quest COMPLETE (${keyA},${keyB}) already completed → status1`);
      return;
    }
    const rows: RewRow[] = rewardsOf(keyA, keyB);
    db.query(
      "UPDATE character_quests SET status = 1, completed_at = strftime('%s','now') WHERE char_id = ? AND key_a = ? AND key_b = ?",
    ).run(conn.charId!, keyA, keyB);
    // persist grants server-side (type1 → points, type2 → game_money, type4 → trophy)
    let p = 0;
    let m = 0;
    let t = 0;
    for (const r of rows) {
      if (r.amount <= 0) continue;
      if (r.rtype === 1) p += r.amount;
      else if (r.rtype === 2) m += r.amount;
      else if (r.rtype === 4) t += r.amount;
    }
    if (p || m || t) {
      db.query(
        "UPDATE characters SET points = points + ?, game_money = game_money + ?, trophy = trophy + ? WHERE id = ?",
      ).run(p, m, t, conn.charId!);
    }
    conn.send(15012, build15012Rewards(keyA, keyB, rows, 0));
    log.info(
      `${conn.remote} quest COMPLETE (${keyA},${keyB}) → 15012 n=${rows.length} (+${p}點數/+${m}貨幣/+${t}獎盃)`,
    );
  });

  // ---- query: 15009 → 15008 state with def rows (creates client record on miss) ----
  registerConnAHandler(15009, (conn, _op, body) => {
    const keyA = body.length >= 2 ? u16(body, 0) : 0;
    const keyB = body.length >= 6 ? u32(body, 2) : 0;
    const def = defOf(keyA, keyB);
    if (!def) {
      conn.send(15008, status1(keyA, keyB));
      log.info(`${conn.remote} quest QUERY unknown key (${keyA},${keyB >>> 0}) → 15008 status1`);
      return;
    }
    const objectives: QuestObjectiveRow[] = objectivesOf(keyA, keyB).map((o) => ({
      target: o.target,
      value: o.value,
      f1: o.f1,
      f2: o.f2,
    }));
    const rewards: QuestRewardRow[] = rewardsOf(keyA, keyB).map((r) => ({
      rtype: r.rtype,
      x: r.x,
      y: r.y,
      amount: r.amount,
    }));
    conn.send(15008, build15008State(keyA, keyB, objectives, rewards));
    log.info(
      `${conn.remote} quest QUERY (${keyA},${keyB}) → 15008 obj=${objectives.length} rew=${rewards.length}`,
    );
  });

  // status≠0 15008 = inert (client reads nothing): [u32 1] + zeros to 16 B
  function status1(keyA: number, keyB: number): Uint8Array {
    const b = build15008State(keyA, keyB, [], []);
    b[0] = 1;
    return b;
  }

  // ---- list: 15013 [u32 npcId] → 15014 (remembers npc for 15004 refresh) ----
  registerConnAHandler(15013, (conn, _op, body) => {
    const npcId = body.length >= 4 ? u32(body, 0) : 0;
    conn.questNpcId = npcId;
    sendList(conn, npcId);
  });

  // quest update request → no-op update (questId 0 misses the lookup)
  registerConnAHandler(15017, (conn) => conn.send(15016, buildQuestUpdateEmpty()));

  // 15004 = quest refresh on room-state transitions → same list as last 15013
  registerConnAHandler(15004, (conn) => {
    sendList(conn, conn.questNpcId ?? 0);
  });

  // 15015 = fire-and-forget state echo (sub_5F4970 → sub_5F4B70); no reply
  registerConnAHandler(15015, (conn) =>
    log.info(`${conn.remote} quest C2S 15015 state-echo (no reply expected)`),
  );
  for (const op of [15018, 15019, 15020]) {
    registerConnAHandler(op, (conn) => log.info(`${conn.remote} quest C2S ${op} safely ignored (debug chat)`));
  }
}
