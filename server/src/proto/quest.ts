/**
 * Quest/mission reply builders (M5) — docs/09 §3 (C2S 15007/15011/15013/15017
 * and gated/debug variants), parsers RE'd from FreeStyleU_DEVM.exe.c:
 *
 * - S2C 15010 (client `sub_5F4970` via pump case15010 → `sub_A70070` →
 *   comp62 `sub_5ECE70` case 0x3AA2): `[u32 type==0][u16 questId][u32 param]`
 *   — 10 B packed (param read unaligned @6); other types ignored. Client
 *   erases the (questId,param) entry, **auto-sends C2S 15015 [u32]** (when
 *   comp62+2264≠0) and shows comp66. Our 14 B all-zero answer parses as
 *   type0/id0/param0 (erase misses, trailing 4 B ignored).
 * - S2C 15012 (client `sub_A6FAA0`, recv-pump case 15012):
 *     [u32 status][u16 v30][u32 v31][u16 v32][u16 n][n × (u16 id, u32, u32, u32 amount)]
 *   status != 0 ⇒ client takes early-error path; (v30,v31) lookup miss ⇒
 *   whole handler no-op; n = 0 ⇒ no reward rows applied. Our success-empty
 *   answer: all zeros, 14 B → guaranteed (0,0) miss.
 *   (M8e fix: the M5-era attribution "15010/15012 = sub_A6FAA0/sub_A72340"
 *   was wrong — `sub_A72340` does not exist in the export, and 15010 is
 *   `sub_5F4970`.)
 * - S2C 15014 (sub_A6EDE0 @774982): **[u16 n]** (header is a u16 — the
 *   reader signature is `_WORD *a2`, `v43 = *a2` (u16), `Src = a2 + 1`
 *   (+2 B); the earlier "dword count" note was wrong), then per NPC-quest
 *   record: `[u16 a][u32 qkey][u16 b][u16 m][m × (u16,u32,u32,u32)=14 B
 *   objective rows][u16 k][k × (u16,u32,u32,u32)=14 B reward rows]`.
 *   qkey → client-side `sub_AD5040` resolves the title from the local
 *   questTitle table (mission.pak) — the server only needs the id.
 *   n = 0 ⇒ empty list — 2 B. Content needs the quest-state model (open).
 * - S2C 15016 (sub_A6EBF0 @774921): [u32 questId][u16 x]; questId lookup miss
 *   (sub_5CA900 → 0) ⇒ pure no-op — 6 B with questId = 0.
 *
 * All three are the *minimal safe* answers: the client parses them without
 * error and applies nothing (no quest state exists server-side yet).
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

/** S2C 15010 / 15012 — quest action ack: success, nothing applied
 *  (15010 = entry-erase no-op, 15012 = reward grant with n=0 → lookup miss). */
export function buildQuestRewardEmpty(): Uint8Array {
  const out = new Uint8Array(14);
  putU32(out, 0, 0); // status = 0 (success)
  putU16(out, 4, 0); // v30
  putU32(out, 6, 0); // v31
  putU16(out, 10, 0); // v32
  putU16(out, 12, 0); // n = 0 rewards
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
 * (client `sub_A6F3E0`, pump case 15008; RE'd 2026-12-16):
 *   [u32 status==0][u16 keyA][u32 keyB][u16 v44][u16 n1]
 *   [n1 × (u16 v38, u32 v35, f32 v37, f32 v34)]      ← objective rows (12 B)
 *   [u16 n2]
 *   [n2 × (u16 v28, u32 v31, u32 v29, u32 v32)]       ← reward rows (14 B)
 * total = 16 + 12·n1 + 14·n2. status≠0 ⇒ handler reads nothing (inert).
 * Trigger: Mission panel `button_msg_yes` → sub_5F4A70 (mirrors
 * `button_msg_accept` → 15007). Minimal success = 16 B: creates/updates the
 * (keyA,keyB) record with empty tables — mission UI refreshes, no data
 * applied (no quest state exists server-side yet).
 */
export function build15008State(keyA: number, keyB: number): Uint8Array {
  const out = new Uint8Array(16);
  putU32(out, 0, 0); // status 0
  putU16(out, 4, keyA & 0xffff);
  putU32(out, 6, keyB >>> 0);
  putU16(out, 10, 0); // v44 → stored @elem+30 on record create
  putU16(out, 12, 0); // n1 = 0 objective rows
  putU16(out, 14, 0); // n2 = 0 reward rows
  return out;
}

/** S2C 15016 — single quest update, id 0 ⇒ lookup miss ⇒ no-op. */
export function buildQuestUpdateEmpty(): Uint8Array {
  const out = new Uint8Array(6);
  putU32(out, 0, 0); // questId = 0 (never exists)
  putU16(out, 4, 0);
  return out;
}
