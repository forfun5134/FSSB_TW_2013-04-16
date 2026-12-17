/**
 * Special-character band builders/parsers (RE 2026-12-17 — docs/11 §9 gap7).
 *
 * Client flow (CInterfaceLayer_CreateChar_Special1 "chargedpopup" +
 * CreateChar_2 special mode, this+252≠0):
 *
 *   init → C2S 8716 [u16 group]  → S2C 8717 group/team list
 *        → C2S 8053 [] (only when group==15) → S2C 8052 char list
 *   click slot → C2S 8043 [sub-op][23 B echo] → S2C 8044 selected state
 *   team page  → C2S 8051 [u16 teamKey][u16 group]   (no reply RE'd [I])
 *   create (CreateChar_2, special mode) → C2S 6201 [u32 typeId][u32 selector]
 *     → S2C 8037 status0 (created) / status2 code −6 (no Lv16+ char on the
 *       account — T_MSG_CHAR_046 「無Lv16以上角色無法創」) /
 *       status2 code 1 (silent re-enable, sub_665170 case1) [V]
 *
 * Layouts:
 *   8717 = [u16 0][u32 count] + count × 39 B [u32 teamId][u16][33 B name]
 *          — reader sub_6691F0: i16@0 read-and-ignored, count = dword@2,
 *            records@6; after the loop the client auto-sends 8051 with the
 *            current team node's u16 field (we ignore 8051, no reply [I]).
 *   8052 = [u32 0][u32 0][u32 count] + count × 55 B record
 *          — reader sub_668E70: count = dword@8 (a2+2), records@12.
 *          record (55 B): [u32 A][23 B B][u32 C][u32 D][u32 E]
 *                         [7 × u16 F][u8 state]
 *            · E = face_id → client map[face_id]=char_id (characterstring.bml,
 *              loader sub_B11540) → sp_text[CharID] TEXT1/CharName lookup
 *              (sub_5B8BF0 → sub_66BBF0/sub_66B840) — VERIFIED chain.
 *            · B (23 B) = opaque server token, echoed verbatim in C2S 8043
 *              (sub_668200 memcpy 0x17) — client never interprets it; we put
 *              face_id in B[0..3] so 8043 can recover the selection.
 *            · state u8: 0 = selectable (stored at node byte40; 1 → popup
 *              T_INFO_CHANGE_CHARACTER_02, 2 = locked/"Position Error").
 *              Ownership not modeled → 0 for all [I].
 *            · A/C/D/F = underivable (never read by the renderers we RE'd)
 *              → 0, documented in docs/11 §7.
 *   8044 = [u32 0][13 × u32][12 × u32] = 104 B — reader sub_66A070 stores
 *          a2[1..13] into detail fields (semantics unverified → 0 [V]) and
 *          a2[14..25] as 12 values with a client-side hardcoded max of 100
 *          (ability-style bars; no asset source → 0 [V]).
 *   8043 = [u32 sub-op][23 B echo][u32][u32] (+ more on sub-op 6, 51 B
 *          total from sub_6742C0) — we read sub-op + B[0..3]=face_id only.
 *   6201 = [u32 typeId][u32 selector] 8 B (senders sub_663280 @410105-era,
 *          sub_671560, sub_672A00 — create confirm in special mode).
 *   8036 cmd table (senders RE'd): cmd0 = 24 B appearance sync
 *          (sub_664590), cmd1 = 34 B extended sync (sub_664DC0), cmd2 = 73 B
 *          create (sub_664730), cmd3 = 4 B DEAD CODE (sub_664CC0 has no
 *          callers), cmd5 = 20 B gated this+284==6 (sub_664FE0).
 *          cmd0/1/5 are state pushes — the client neither disables the
 *          create button nor waits for a reply → logged, no reply [I].
 */

export interface SpecialCharRow {
  faceId: number;
  charId: string;
  charName: string;
}

export interface SpecialTeamRow {
  teamId: number;
  teamName: string;
}

/** S2C 8717 — group/team list (reply to C2S 8716). */
export function build8717Teams(rows: readonly SpecialTeamRow[]): Uint8Array {
  const out = new Uint8Array(6 + rows.length * 39);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, 0, true); // i16@0 read-and-ignored by the client
  dv.setUint32(2, rows.length, true); // count (loop bound *(this+508))
  let o = 6;
  for (const r of rows) {
    dv.setUint32(o, r.teamId >>> 0, true); // A [I] = TeamID
    dv.setUint16(o + 4, 0, true); // B — flows into the auto-sent 8051, which we ignore [V]
    // 33 B name, NUL-padded ASCII (teamstring.bml names are ASCII)
    const name = r.teamName.slice(0, 32);
    for (let i = 0; i < name.length; i++) out[o + 6 + i] = name.charCodeAt(i) & 0xff;
    o += 39;
  }
  return out;
}

/** S2C 8052 — special-char slot list (reply to C2S 8053). */
export function build8052Chars(rows: readonly SpecialCharRow[]): Uint8Array {
  const out = new Uint8Array(12 + rows.length * 55);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 0, true); // status (never checked by sub_668E70, kept 0)
  dv.setUint32(4, 0, true); // @4 — semantics unverified [V]
  dv.setUint32(8, rows.length, true); // count
  let o = 12;
  for (const r of rows) {
    dv.setUint32(o, 0, true); // A [V] underivable
    // B = 23 B opaque token: face_id in the first u32 (echoed in C2S 8043)
    dv.setUint32(o + 4, r.faceId >>> 0, true);
    dv.setUint32(o + 27, 0, true); // C [V]
    dv.setUint32(o + 31, 0, true); // D [V]
    dv.setUint32(o + 35, r.faceId >>> 0, true); // E = map key → sp_text lookup
    // 7 × u16 F @40..53 [V] underivable → 0
    out[o + 54] = 0; // state = selectable [I] (ownership not modeled)
    o += 55;
  }
  return out;
}

/** S2C 8044 — selected-char state (reply to C2S 8043). */
export function build8044State(): Uint8Array {
  // [u32 0][13×u32 detail fields][12×u32 values (client max = 100)]
  const out = new Uint8Array(104);
  // status0 → the sub_66A070 store path; all payload fields are
  // semantics-unverified/underivable → 0 (documented in docs/11 §7).
  return out;
}

/** C2S 6201 — 8 B [u32 typeId][u32 selector]. */
export function parse6201(body: Uint8Array): { typeId: number; selector: number } | null {
  if (body.length < 8) return null;
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  return { typeId: dv.getUint32(0, true), selector: dv.getUint32(4, true) };
}

/** C2S 8043 — recover face_id from our 23 B token (B[0..3]). */
export function parse8043(body: Uint8Array): { subOp: number; faceId: number } | null {
  if (body.length < 8) return null;
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  return { subOp: dv.getUint32(0, true), faceId: dv.getUint32(4, true) };
}

/** C2S 8716 / 8051 / 8053 / 8056-ish trivial bodies. */
export function parseU16(body: Uint8Array): number {
  if (body.length < 2) return -1;
  return body[0]! | (body[1]! << 8);
}
