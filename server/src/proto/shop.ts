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
 * - S2C 6066 (sub_749330 @410105, MyItemShop switch 0x17B2) — REAL records
 *   since the inventory wave (2026-12-17):
 *     [u32 mode][u32 totalCount][u32 scrollPos][u32 n] + n × record
 *   record (variable): [u32 rec0][u32 itemCode][u32@52][u16@56][u32@60
 *   category][u32 tag] (+3×u32 if tag 1/-2 = timed | +1×u32 if tag 2 =
 *   stack count@80) [u32 type@84][u32@88][u32 badge@244][u32 k@248]
 *   + k×(u32 key, u32 value, u32 extra) + [u8 state@252].
 *   Semantics pinned from the renderer (sub_74C330): itemCode → u{code}.png
 *   sprite + name lookup sub_5E9BF0; @60 category (0 = plain → badge
 *   switch @244 case0 hides extras); tag 1/-2 → time text (payload@68:
 *   -1 permanent), tag 2 → stack count @80; type@84 = info-panel group
 *   (-1 = hidden, 0/20/957/4100–4200 = special text tables); k-rows =
 *   stat lines (T_INFO_DATA_065+); state@252 ∈ 0..3 badge flag.
 *   Header: mode = 6061 kind echoed [I], totalCount = real item count
 *   (page math (n-1)/15+1), scrollPos = 0 (top).
 *   CONFLICT [V]: CInterfaceLayer_Item's case 0x17B2 (sub_AF63A0 @838949)
 *   parses a DIFFERENT record (u32,u32,u32,u32,tag … k×2u32, no u8) — but
 *   the Item layer never sends 6061 (senders = MySkillShop/SkillShop/
 *   RandomCard/SpecialClothes/CoachCard shops → MyItemShop view), so the
 *   MyItemShop shape is the one our replies must satisfy.
 *
 * - S2C 6102 (sub_6D3960 @358383; verified again sub_70BE00/sub_859B60/
 *   sub_75F650): [u32 status] ONLY — all readers branch on *a2 == 0 and
 *   drive UI commands; there is NO skill list in 6102.
 *   status == 0 ⇒ client opens the skill panel; ours: status 0 — 4 B.
 *
 * - S2C 6114 (sub_75F860 @419304, MySkillShop switch 0x17E2) — fills
 *   scroll_myskill_unequip_list (= currently-EQUIPPED skills [I]):
 *     [u32 n] + n × [u32 kind][u32 skillNo][u32 stored][u32 k][k×(u32,u32)]
 *   kind/skillNo → sub_5EA1A0/5EA480 (kind==1 → "training" table by no,
 *   else "skill" table key "no+kind" — both loaded from skillshop.txt);
 *   k-pairs → sub_5F69D0 (text key, signed value) = stat lines (no source
 *   → k = 0 honest).
 *
 * - S2C 6116 (sub_762260 @420177, MySkillShop switch 0x17E4) — fills
 *   scroll_myskill_equip_list (= equip POOL [I]):
 *     [u32 totalOwned][u32 nCounts][nCounts×u32][3×u16][u32 m][m × record]
 *   record = [u32 kind][u32 skillNo][u32][u32 k][k×(u32,u32)].
 *   totalOwned feeds page math (total-1)/20+1 and the 20/20 "equip full"
 *   check (T_MSG_ITEM_072); nCounts/3×u16 = slot/point widgets (0 = no
 *   skill-point economy modeled — honest).
 *
 * - S2C 6118 (sub_763580 @420543, MySkillShop switch 0x17E6) — equip/unequip
 *   ACTION result: [u32 status][u32 kind][u32 skillNo] (12 B; -3 adds a
 *   u32 tail for the T_MSG_ITEM_012 name pair; -2/-4 = error popups
 *   T_MSG_ITEM_111/055/072; status 0 = default → silent no-op).
 *   Reply to C2S 6117 ([u32 kind][u32 skillNo] = the acted record's qword).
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

export interface InvItemRow {
  id: number; // character_items rowid — the per-instance row id (rec0)
  code: number; // itemshop.txt code (client resolves name/icon)
}

/**
 * S2C 6066 with REAL records (inventory wave).  Record = 39 B fixed shape:
 * [u32 rec0][code][u32 @52][u16 @56][u32 cat][u32 tag 0]
 * [u32 0xFFFFFFFF type @84 = info panel hidden][u32 @88][u32 badge]
 * [u32 k][u8 state].
 * Field semantics RE'd 2026-12-17 (sub_749330 parse + sub_74C330 renderer +
 * MyItemShop click handlers):
 *   rec0  = item INSTANCE id — the button_itemlock click sends it back as
 *           (rec0, code) in cmd 28 (sub_7855F0), and button_feed fires only
 *           for rec0 ∈ (−10,0) → send 7087 [rec0] — a real positive
 *           character_items.id is the honest value (feed branch stays dead
 *           for non-feed items) [V: official id space = their db]
 *   @56   = item-LOCK flag (u16) — badge switch case 1 + config
 *           dword_11B68FC: ≠0 → button_itemlock shown / button_sell hidden;
 *           0 → both shown.  We send badge 0 (case0) so the branch never
 *           runs; 0 = unlocked is the true state of a bag item [V]
 *   @52   = stored into the name blob (Destination[11]), never read by the
 *           renderer or click paths [V] → 0
 *   @88   = stored (v18), never read [V] → 0
 *   cat/tag/type/badge/k zeros = the renderer's clean plain-item path
 *   (badge switch case0, no time/stack text, no stat lines); type −1 =
 *   info panel hidden.
 */
export function build6066Inventory(
  kind: number,
  items: readonly InvItemRow[],
  scrollPos = 0,
): Uint8Array {
  const n = items.length;
  const out = new Uint8Array(16 + n * 39);
  putU32(out, 0, kind >>> 0); // mode = 6061 kind echoed [I]
  putU32(out, 4, n); // totalCount → page math (n-1)/15+1
  putU32(out, 8, scrollPos >>> 0); // scroll restore (0 = top)
  putU32(out, 12, n);
  let o = 16;
  for (const it of items) {
    putU32(out, o, it.id >>> 0); // rec0 = instance id (lock cmd28 carries it)
    putU32(out, o + 4, it.code >>> 0);
    putU32(out, o + 8, 0); // @52 write-only [V]
    out[o + 12] = 0; // @56 u16 = item-lock flag (0 = unlocked) [V]
    out[o + 13] = 0;
    putU32(out, o + 14, 0); // @60 category 0 = plain (badge switch case0)
    putU32(out, o + 18, 0); // tag 0 = no time/stack payload
    putU32(out, o + 22, 0xffffffff); // type@84 = -1 → info panel hidden
    putU32(out, o + 26, 0); // @88 write-only [V]
    putU32(out, o + 30, 0); // badge switch @244 → case0
    putU32(out, o + 34, 0); // k = 0 stat lines (no source)
    out[o + 38] = 0; // state@252 = plain (no equipped badge)
    o += 39;
  }
  return out;
}

export interface SkillListRow {
  kind: number; // skillshop.txt Kind
  no: number; // skillshop.txt SkillNo
}

/** S2C 6114 — equipped-skills list (scroll_myskill_unequip_list). */
export function build6114Equipped(rows: readonly SkillListRow[]): Uint8Array {
  const out = new Uint8Array(4 + rows.length * 16);
  putU32(out, 0, rows.length);
  let o = 4;
  for (const r of rows) {
    putU32(out, o, r.kind >>> 0);
    putU32(out, o + 4, r.no >>> 0);
    putU32(out, o + 8, 0); // stored field — renderer never reads it [I]
    putU32(out, o + 12, 0); // k = 0 stat pairs (no source)
    o += 16;
  }
  return out;
}

/**
 * S2C 6116 — equip-pool list (scroll_myskill_equip_list):
 * [u32 totalOwned][u32 nCounts][nCounts×u32 counts][3×i16 hours][u32 m]
 * + m × 16 B records.  RE'd 2026-12-17 from reader `sub_762260` @420253
 * + render decision @419964 (MySkillShop layer):
 *   - counts (3 = the three category slots) segment the rows cumulatively;
 *     the render loop maps each row index to cat 0/1/2 and **sum must cover
 *     m** (cat tab mapping — myskill/gameskill/ActionSlot — [V]);
 *   - 3×i16 = per-category display hours as `T_INFO_DATA_300` "%d小時"
 *     with the **−1 = blank** sentinel (`word == −1` hides the widget);
 *     all −1 ⇒ no hour text anywhere (no hour economy modeled).
 */
export function build6116Pool(totalOwned: number, rows: readonly SkillListRow[]): Uint8Array {
  const m = rows.length;
  const out = new Uint8Array(30 + m * 16); // 4+4+12+6+4 header
  putU32(out, 0, totalOwned); // page math + 20/20 full check
  putU32(out, 4, 3); // nCounts = three category counts
  putU32(out, 8, m); // cat0 holds the whole homogeneous pool [V tab]
  putU32(out, 12, 0);
  putU32(out, 16, 0);
  // 3 × i16 hours @20/@22/@24 = −1 = blank (no "%d小時" render)
  out[20] = 0xff;
  out[21] = 0xff;
  out[22] = 0xff;
  out[23] = 0xff;
  out[24] = 0xff;
  out[25] = 0xff;
  putU32(out, 26, m); // record count
  let o = 30;
  for (const r of rows) {
    putU32(out, o, r.kind >>> 0);
    putU32(out, o + 4, r.no >>> 0);
    putU32(out, o + 8, 0); // stored field [I]
    putU32(out, o + 12, 0); // k = 0 stat pairs (no source)
    o += 16;
  }
  return out;
}

/** S2C 6118 — equip/unequip action result (status 0 = silent success). */
export function build6118Status(kind: number, no: number, status = 0): Uint8Array {
  const out = new Uint8Array(12);
  putU32(out, 0, status >>> 0);
  putU32(out, 4, kind >>> 0);
  putU32(out, 8, no >>> 0);
  return out;
}

/**
 * S2C 6887 — ActionSlot inventory (reader `sub_767910` @422364):
 * `[u16 n][n × [u32 code][u8 panel][u32 sec]]` = 2 + 9n. panel 1 → the Key
 * list (this+29660), else → the Ceremony list (this+29676); sec feeds the
 * `text_ActionSlot_Inventory_period%d` duration text via sub_769FE0
 * (天/小時/分鐘 from seconds). No action-ownership source exists (codes
 * live only in actionslot.txt; no DB table, absent from item_defs) →
 * the server sends n = 0 (honest empty).
 */
export function build6887ActionInv(
  rows: readonly { code: number; panel: number; sec: number }[] = [],
): Uint8Array {
  const out = new Uint8Array(2 + 9 * rows.length);
  out[0] = rows.length & 0xff;
  out[1] = (rows.length >> 8) & 0xff;
  let o = 2;
  for (const r of rows) {
    putU32(out, o, r.code >>> 0);
    out[o + 4] = r.panel & 0xff;
    putU32(out, o + 5, r.sec >>> 0);
    o += 9;
  }
  return out;
}

/**
 * S2C 6889 / 6891 — ActionSlot slot assignments (readers `sub_767B50`
 * @422418 / `sub_767E10` @422502): `[u16 n][n × [u32 code][u32 sec]]` =
 * 2 + 8n. 6889 fills widget rows 5..9 (Key slots, ≤5), 6891 rows 15..19
 * (Ceremony slots, 5); empty slot = code −1 (the `!= -1` gate at
 * @423237). No slot model exists → n = 0 (honest empty).
 */
export function buildActionSlotSlots(
  rows: readonly { code: number; sec: number }[] = [],
): Uint8Array {
  const out = new Uint8Array(2 + 8 * rows.length);
  out[0] = rows.length & 0xff;
  out[1] = (rows.length >> 8) & 0xff;
  let o = 2;
  for (const r of rows) {
    putU32(out, o, r.code >>> 0);
    putU32(out, o + 4, r.sec >>> 0);
    o += 8;
  }
  return out;
}

/**
 * S2C 6893 — ActionSlot equip/remove result (reader `sub_769E20` @423408):
 * `[i16 status][u8][u8][u32][u8]` = 9 B. status 0 → the client re-fires
 * 6886+6890+6888 (full refresh); −2 → T_INFO_DATA_628「動作欄位不足…」;
 * −3 → T_INFO_DATA_629「示威動作必須…」. Tail @2..@8 is read but never
 * used on any path → zeros.
 */
export function build6893ActionResult(status = 0): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = status & 0xff;
  out[1] = (status >> 8) & 0xff;
  return out;
}

/**
 * S2C 6898 — ActionSlot reset ack (reader `sub_76A350` @423600):
 * `[i16 status]`; status 0 → the client re-fires 6886+6888+6890.
 */
export function build6898ResetAck(status = 0): Uint8Array {
  const out = new Uint8Array(2);
  out[0] = status & 0xff;
  out[1] = (status >> 8) & 0xff;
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
