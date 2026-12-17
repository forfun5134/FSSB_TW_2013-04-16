/**
 * Shop-family reply builders (M7a) — docs/09 §3.1, RE'd from FreeStyleU_DEVM.exe.c.
 *
 * - S2C 6062 (sub_6D3520 @358270, ItemShop + MyItemShop switch 0x17AE):
 *     [u32 status]
 *   status == 0  ⇒ client opens the shop panels (layers 16/14/61);
 *   status == -2 ⇒ error popup T_MSG_NET_033;
 *   other        ⇒ error popup T_MSG_NET_029.
 *   Our success answer: status 0 — 4 B.
 *
 * - S2C 6066 (sub_749330 @410105, MyItemShop switch 0x17B2):
 *     [u32 mode][u32 totalCount][u32 scrollPos][u32 n]
 *     + n × record (u32 code, u32 nameKey, u32, u16, u32, u32 status,
 *       conditional 1–3×u32, 4×u32, k × 3×u32, u8 …)   — variable length!
 *   n = 0 ⇒ header only; client builds 1 empty page ((0-1)/15+1) — 16 B.
 *   Records are NOT built yet (needs live layout verification); the empty
 *   list is the minimal safe answer that parses without error.
 *
 * - S2C 6102 (sub_6D3960 @358383, ItemShop switch 0x17D6):
 *     [u32 status]
 *   status == 0 ⇒ client opens the skill panel (branch on layer +5168:
 *   1 → layer 20, 2 → layer 27); nonzero ⇒ other popups.
 *   Our answer: status 0 — 4 B (same bytes as 6062).
 */

function putU32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

/** S2C 6062 / 6102 — shop / skill panel open-ack (status 0). */
export function buildShopOpenAck(): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, 0); // status = 0 (open)
  return out;
}

/** S2C 6066 — MyItemShop inventory list, empty (header only, n = 0). */
export function buildInventoryEmpty(): Uint8Array {
  const out = new Uint8Array(16);
  putU32(out, 0, 0); // mode
  putU32(out, 4, 0); // totalCount ⇒ 1 empty page
  putU32(out, 8, 0); // scrollPos
  putU32(out, 12, 0); // n = 0 records
  return out;
}

/** S2C 6064 — shop back-nav ack for C2S 6063 (button_icon_goback).
 *  [u32 0] — status0 closes popup comps 61/19 + refresh (sub_6DB4E0 @361941). */
export function buildShopBackAck(): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, 0);
  return out;
}

/** S2C 6068 type5 — inert ack for the info-tab query (C2S 6067):
 *  [u32 5] — sub_6D49D0 skips EVERY payload read on type5 (pure return). */
export function buildInfoAck(): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, 5);
  return out;
}

/** S2C 6070 — empty item-op event stream (reply to C2S 6069 undress):
 *  [u32 0xFFFFFFFF] — sub_6D7CB0's `while (type != -1)` exits immediately. */
export function buildItemEventEmpty(): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, 0xffffffff);
  return out;
}
