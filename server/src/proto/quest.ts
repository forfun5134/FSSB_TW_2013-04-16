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
 * - S2C 15014 (sub_A6EDE0 @774982): [u32 n][n × quest records (28 B sub-rows)].
 *   n = 0 ⇒ no records — 4 B.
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

/** S2C 15014 — NPC quest list, empty list. */
export function buildQuestNpcListEmpty(): Uint8Array {
  return new Uint8Array(4); // n = 0 records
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
