/**
 * Quest/mission reply builders — docs/09 §3; parsers RE'd from
 * FreeStyleU_DEVM.exe.c (C2S bodies confirmed 2026-12-17):
 *
 * C2S 15007 (accept, `sub_A6F920` ← Mission `button_msg_accept`):
 *   `[u16 keyA][u32 keyB][u32 comp62+2264]` = 10 B → S2C 15010.
 * C2S 15011 (complete/turn-in, `sub_A6FEF0` ← `button_detailinfo_complete`):
 *   same 10 B body → S2C 15012.
 * C2S 15009 (query, `sub_5F4A70` ← `button_msg_yes`): `[u16 keyA][u32 keyB]`
 *   = 6 B → S2C 15008.
 * C2S 15013 (list, `sub_A6F310` ← CNPC-info case5): `[u32 npcId]` (the
 *   NPC-info record's first dword) → S2C 15014.
 *
 * - S2C 15010 (client `sub_5F4970`): `[u32 type==0][u16 keyA][u32 keyB]`
 *   = 10 B packed (keyB unaligned @6). Client erases the (keyA,keyB) entry
 *   from its offer list (sub_AD6340, elem+4/+8 match), **auto-sends C2S
 *   15015 [u32]** (when comp62+2264≠0) and shows comp66.
 * - S2C 15012 (client `sub_A6FAA0`): `[u32 status][u16 keyA][u32 keyB]
 *   [u16 v32][u16 n][n × (u16 rtype, u32 x, u32 y, u32 amount)]` — status≠0
 *   ⇒ early-error path; (keyA,keyB) lookup miss ⇒ no-op. rtype 1/2/4 with
 *   amount>0 accumulates into profile+3912/+3916/+3920 (v27[624..626] with
 *   v27 = profile+1416), then quest erase + `T_MSG_QUEST_12` popup + comp66.
 * - S2C 15008 (client `sub_A6F3E0`): `[u32 status][u16 keyA][u32 keyB@6]
 *   [u16 v44][u16 n1][n1 × (u16, u32, f32, f32)=14 B objectives][u16 n2]
 *   [n2 × (u16, u32, u32, u32)=14 B rewards]` = 16 + 14(n1+n2) B for the
 *   status0 path (M5's "12·n1" was wrong — sub_A6F3E0 reads 2+4+4+4).
 *   status≠0 ⇒ handler reads nothing. Miss ⇒ creates CDataMyQuest (key →
 *   +4/+8, v44 → +30, title via sub_AD5040(qkey)).
 * - S2C 15014 (sub_A6EDE0): **[u16 n]** header (u16 — `_WORD *a2`,
 *   `Src = a2 + 1` = +2 B; the M5 "dword" note was wrong), per record:
 *   `[u16 a][u32 qkey][u16 b][u16 m][m × 14 B objectives][u16 k][k × 14 B
 *   rewards]`; qkey → client-side title lookup (mission.pak questTitle).
 * - S2C 15016 (sub_A6EBF0): `[u32 questId][u16 x]`; id 0 ⇒ no-op — 6 B.
 *
 * State model: `character_quests` + `quest_defs`/`quest_objectives`/
 * `quest_rewards` (migration 003; defs = DERIVED config, texts resolve
 * client-side from mission.pak by id).
 */

function putU16(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
}

function putU32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

/** S2C 15010 — accept ack: `[u32 0][u16 keyA][u32 keyB]` (10 B packed). */
export function build15010Accepted(keyA: number, keyB: number): Uint8Array {
  const out = new Uint8Array(10);
  putU32(out, 0, 0); // type 0 (only type the client reads)
  putU16(out, 4, keyA & 0xffff);
  putU32(out, 6, keyB >>> 0); // unaligned @6 — client reads it unaligned
  return out;
}

export interface QuestRewardRow {
  rtype: number; // 1 → profile+3912, 2 → +3916, 4 → +3920 (client apply)
  x: number;
  y: number;
  amount: number; // applied only when > 0
}

/**
 * S2C 15012 — quest completion reply.
 * status 0 + rows: client applies amounts, erases the quest, pops
 * T_MSG_QUEST_12.  status ≠ 0: early-error path (client reads nothing).
 */
export function build15012Rewards(
  keyA: number,
  keyB: number,
  rows: readonly QuestRewardRow[],
  status = 0,
): Uint8Array {
  const out = new Uint8Array(14 + rows.length * 14);
  putU32(out, 0, status >>> 0);
  putU16(out, 4, keyA & 0xffff);
  putU32(out, 6, keyB >>> 0);
  putU16(out, 10, 0); // v32 — read, never used (skip field)
  putU16(out, 12, rows.length);
  let o = 14;
  for (const r of rows) {
    putU16(out, o, r.rtype & 0xffff);
    putU32(out, o + 2, r.x >>> 0);
    putU32(out, o + 6, r.y >>> 0);
    putU32(out, o + 10, r.amount >>> 0);
    o += 14;
  }
  return out;
}

/** S2C 15014 — NPC quest list, empty list ([u16 n = 0]). */
export function buildQuestNpcListEmpty(): Uint8Array {
  return new Uint8Array(2); // u16 n = 0 records
}

export interface QuestNpcRow {
  a: number; // u16 @record+0 (stored CDataNPCQuest+4)
  qkey: number; // u32 → client resolves title via sub_AD5040
  b: number; // u16 (stored CDataNPCQuest+60)
  objectives: readonly (readonly [number, number, number, number])[]; // m × 14 B
  rewards: readonly (readonly [number, number, number, number])[]; // k × 14 B
}

/**
 * S2C 15014 — full NPC quest list (layout RE sub_A6EDE0 2026-12-17).
 * Sub-row field SEMANTICS are UNVERIFIED-0 (which u32 = count/param) —
 * only wire shape is proven; populate once quest state exists.
 */
export function buildQuestNpcList(rows: readonly QuestNpcRow[]): Uint8Array {
  let size = 2;
  for (const r of rows) size += 8 + 2 + r.objectives.length * 14 + 2 + r.rewards.length * 14;
  const out = new Uint8Array(size);
  putU16(out, 0, rows.length);
  let o = 2;
  for (const r of rows) {
    putU16(out, o, r.a & 0xffff);
    putU32(out, o + 2, r.qkey >>> 0);
    putU16(out, o + 6, r.b & 0xffff);
    o += 8;
    putU16(out, o, r.objectives.length);
    o += 2;
    for (const [x, y, z, w] of r.objectives) {
      putU16(out, o, x & 0xffff);
      putU32(out, o + 2, y >>> 0);
      putU32(out, o + 6, z >>> 0);
      putU32(out, o + 10, w >>> 0);
      o += 14;
    }
    putU16(out, o, r.rewards.length);
    o += 2;
    for (const [x, y, z, w] of r.rewards) {
      putU16(out, o, x & 0xffff);
      putU32(out, o + 2, y >>> 0);
      putU32(out, o + 6, z >>> 0);
      putU32(out, o + 10, w >>> 0);
      o += 14;
    }
  }
  return out;
}

/**
 * S2C 15008 — quest state reply to C2S 15009 [u16 keyA][u32 keyB]
 * (client `sub_A6F3E0`, pump case 15008; layout RE-verified 2026-12-17:
 *   [u32 status==0][u16 keyA][u32 keyB@6][u16 v44][u16 n1]   ← header 14 B
 *   [n1 × (u16, u32, f32, f32)]  ← objective rows **14 B** (M5's 12 was wrong)
 *   [u16 n2]
 *   [n2 × (u16, u32, u32, u32)]  ← reward rows 14 B
 * total = 16 + 14·(n1+n2). status≠0 ⇒ handler reads nothing (inert).
 * Trigger: Mission panel `button_msg_yes` → sub_5F4A70 (mirrors
 * `button_msg_accept` → 15007).
 */
export interface QuestObjectiveRow {
  target: number; // u16 (QTargetType id)
  value: number; // u32
  f1: number; // f32 progress pair [I] — 0/0 = honest fresh state
  f2: number; // f32
}

export function build15008State(
  keyA: number,
  keyB: number,
  objectives: readonly QuestObjectiveRow[] = [],
  rewards: readonly QuestRewardRow[] = [],
): Uint8Array {
  const out = new Uint8Array(16 + (objectives.length + rewards.length) * 14);
  putU32(out, 0, 0); // status 0
  putU16(out, 4, keyA & 0xffff);
  putU32(out, 6, keyB >>> 0); // unaligned @6 (client reads unaligned)
  putU16(out, 10, 0); // v44 → stored @elem+30 on record create
  putU16(out, 12, objectives.length); // n1
  let o = 14;
  for (const r of objectives) {
    putU16(out, o, r.target & 0xffff);
    putU32(out, o + 2, r.value >>> 0);
    const dv = new DataView(out.buffer, out.byteOffset);
    dv.setFloat32(o + 6, r.f1, true);
    dv.setFloat32(o + 10, r.f2, true);
    o += 14;
  }
  putU16(out, o, rewards.length); // n2
  o += 2;
  for (const r of rewards) {
    putU16(out, o, r.rtype & 0xffff);
    putU32(out, o + 2, r.x >>> 0);
    putU32(out, o + 6, r.y >>> 0);
    putU32(out, o + 10, r.amount >>> 0);
    o += 14;
  }
  return out;
}

/** S2C 15016 — single quest update, id 0 ⇒ lookup miss ⇒ no-op. */
export function buildQuestUpdateEmpty(): Uint8Array {
  const out = new Uint8Array(6);
  putU32(out, 0, 0); // questId = 0 (never exists)
  putU16(out, 4, 0);
  return out;
}
