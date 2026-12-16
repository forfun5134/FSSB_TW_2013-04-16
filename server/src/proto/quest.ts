/**
 * Quest/mission reply builders (M5) — docs/09 §3 (C2S 15007/15011/15013/15017
 * and gated/debug variants), parsers RE'd from FreeStyleU_DEVM.exe.c:
 *
 * - S2C 15010 / 15012 (sub_A6FAA0 @775385, sub_A72340 @775600):
 *     [u32 status][u16 v30][u32 v31][u16 v32][u16 n][n × (u16 id, u32, u32, u32 amount)]
 *   status != 0 ⇒ client takes early-error path; n = 0 ⇒ no reward rows applied.
 *   Our success-empty answer: all zeros, 14 B.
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

/** S2C 15010 / 15012 — quest action → reward grant, success with no rewards. */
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

/** S2C 15016 — single quest update, id 0 ⇒ lookup miss ⇒ no-op. */
export function buildQuestUpdateEmpty(): Uint8Array {
  const out = new Uint8Array(6);
  putU32(out, 0, 0); // questId = 0 (never exists)
  putU16(out, 4, 0);
  return out;
}
