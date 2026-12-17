/**
 * Character-creation wire formats — RE'd from FreeStyleU_DEVM.exe.c
 * 2026-12-16 (docs/09 §3.2).  No zeros are invented: every field below is
 * either read from the client's real request or documented why it starts
 * at its initial value.
 *
 *   C2S 8036 (create)  — sender sub_664730 @311737 (CreateChar_2
 *     "button_character_top_create"; name read from textinput_charid,
 *     length-validated client-side 4..14 bytes before send):
 *       [u32 cmd=2][u32 slot][15B name][12×u32 appearance/type][u16 pos]
 *       = 73 B exactly (v9[73] in the decompile).
 *     Other cmds seen: 3 = sub_664CC0 (variant), 5 = sub_664DC0/664FE0 —
 *     logged, not interpreted (special-char flows).
 *
 *   S2C 8037 (create reply) — reader sub_665170 @311910:
 *     status 0 = success: 7×u32 + 12×{u32,u32} = 124 B (client stores the
 *       fields into the create-UI model and drives a progress bar with
 *       field⑥/100 — RE: `v57 = (double)v58[55] / 100.0`).
 *     status 2 = error: [u32 code] → client popup (RE mapping):
 *       -1 → T_MSG_CHAR_012  「這個暱稱已被使用」 (duplicate name)
 *       -2/-5/-7/-3 → T_MSG_CHAR_044 「角色名稱不可使用禁止語詞」 (banned word)
 *       -4 → T_MSG_CHAR_045 「無法使用特殊符號」 (illegal symbol)
 *       -6 → T_MSG_CHAR_046 「帳號內無Lv16以上角色無法創」 (special-char gate)
 *       -10/-11/-22/-110 → T_MSG_ITEM_* (purchase errors; not creation)
 *     status 1 / 5 = char-detail variants (read, unused by this server yet).
 *
 *   C2S 8038 (announce current char) — sender sub_623B20 @278600, called
 *     from CInterfaceLayer_Channel::sub_618C30 case 4 with the client's
 *     stored char name (profile+4057): body = 15 B NUL-padded name.
 *
 *   S2C 6013 (create gate) — reader sub_6215D0 @280429: [u32 1] → popup
 *     T_MSG_CHAR_002「點選[創造角色]創造新的角色。」; status 0 = no-op.
 *     Push timing when the account has no character is inferred [I] —
 *     live-verify in docs/10.
 */

export interface CreateChar8036 {
  cmd: number; // @0 — 2 = create (sub_664730); 3/5 = other variants
  slot: number; // @4 — this+252 (create-screen slot/flag)
  name: string; // @8 — 15 B NUL-padded (client pre-checked 4..14 bytes)
  p: number[]; // @23 — 12 × u32 appearance/type params (stored verbatim)
  pos: number; // @71 — u16 this+284
}

/** Parse the 73 B C2S 8036 body. Throws on short frames. */
export function parse8036(body: Uint8Array): CreateChar8036 {
  if (body.length < 73) throw new Error(`8036: ${body.length} B < 73`);
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const p: number[] = [];
  for (let i = 0; i < 12; i++) p.push(dv.getUint32(23 + i * 4, true));
  const nameBytes = body.subarray(8, 23);
  const z = nameBytes.indexOf(0);
  // Big5/CP950 on the wire (TW client); ASCII decodes identically.
  const name = new TextDecoder("big5").decode(z >= 0 ? nameBytes.subarray(0, z) : nameBytes);
  return {
    cmd: dv.getUint32(0, true),
    slot: dv.getUint32(4, true),
    name,
    p,
    pos: dv.getUint16(71, true),
  };
}

/**
 * S2C 8037 status 0 (124 B) — the client's create-complete state frame.
 * Field plan (RE sub_665170 status-0 branch; [I] marks the assignments the
 * decompile only shows being *stored*, not the semantics of):
 *   ① char id (db, real)      ② type id 300/302/307/308 (from 8036)
 *   ③ slot (from 8036)        ④..⑤ unverified (0 — new-char initial)
 *   ⑥ exp/progress % (0 = a genuinely new character, not a placeholder)
 *   ⑦ unverified (0)
 *   then 12 × {u32,u32} customize slots: the 9 real appearance params from
 *   8036 map to the first 9 pairs [I] (count 0 = no stack), the remaining 3
 *   pairs are empty slots (0,0) — an empty customize list is the true
 *   initial state of a freshly created character.
 */
export function build8037State(opts: {
  id: number;
  typeId: number;
  slot: number;
  appearance: number[]; // the 12 p[] params from 8036
}): Uint8Array {
  const out = new Uint8Array(124);
  const dv = new DataView(out.buffer);
  const put = (o: number, v: number) => dv.setUint32(o, v >>> 0, true);
  put(0, opts.id);
  put(4, opts.typeId);
  put(8, opts.slot);
  // ④⑤ @12,@16 stay 0 — semantics unverified in sub_665170 (documented)
  // ⑥ @20 = 0% — new character has no exp (real initial state)
  // ⑦ @24 stays 0 — semantics unverified
  const app = opts.appearance;
  for (let j = 0; j < 12; j++) {
    const off = 28 + j * 8;
    put(off, app[j] ?? 0); // customize item id (real appearance param)
    put(off + 4, 0); // stack count — empty for a new character
  }
  return out;
}

/** S2C 8037 status 2 (8 B) — error code (see header for the mapping). */
export function build8037Error(code: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setUint32(0, 2, true);
  new DataView(out.buffer).setUint32(4, code | 0, true);
  return out;
}

/** Parse C2S 8038 — 15 B NUL-padded char name. */
export function parse8038(body: Uint8Array): string {
  if (body.length < 15) throw new Error(`8038: ${body.length} B < 15`);
  const z = body.indexOf(0);
  return new TextDecoder("big5").decode(z >= 0 ? body.subarray(0, z) : body.subarray(0, 15));
}

/** S2C 6013 [u32 1] — "no character, create one" gate (T_MSG_CHAR_002). */
export function build6013Gate(): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, 1, true);
  return out;
}
