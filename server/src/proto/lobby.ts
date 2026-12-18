/**
 * Lobby/channel/room builders & parsers — docs/09 §4/§5, RE'd2026-12-16:
 *  - 6007 user list: [u32 v16][u32 count][count×78B]      (sub_6321D0)
 *  - 3002 room list: [u32 listSel][u32 case] + payload     (sub_709E00)
 *      case0: [u32 subtype]  (reset/filter)
 *      case1/2: 91B record + n×10B subentries (one room per message)
 *  - 4002 status: [u32 status]                             (sub_81AE40)
 *  - 4006 join cue: [15B field1][15B ownCharName]          (sub_8306A0)
 *  - 8010 room-enter: [u32 roomId][33B name][31B]          (sub_8350E0)
 *  - 5002 chat: [u32 type][u8 flag][15B sender][u32 len][text NUL]
 *      (type==5 inserts an extra u32 before the sender block)
 *  - 6025 start result: [u32 code]
 * C2S: 6006 [u32][u32][u8]; 3001 [u32 listSel][u32 state]…;
 *      8019 [33B][17B][u8][u16 n][u8][n×u16][u32?]; 8005 [u32 0][u32 roomId];
 *      4003 [u32][15B name]; 4005 [15B name]; 15301 empty; 6022/6046 [u32 0];
 *      5001 [u32 type][u32 len][text len+1] (+optional15B block);
 *      5031 [15B charname][101B text][u32 target];
 *      1003/1023 stage handshake = P(205B) + … (docs/09 §2).
 *      6008 [u32 tab]; 6010 [u32 entryId][17B str]; 6012 [u32 id]
 *      (RE 2026-12-16 round: channel-list/entrance/feature queries).
 */

import { encodeBig5Fixed } from "./big5";

export const STAGE_MAGIC = "A187FC0631150D53";

// ---------- byte helpers ----------

function u32(b: Uint8Array, off: number): number {
  if (off + 4 > b.length) return 0;
  return (b[off]! | (b[off + 1]! << 8) | (b[off + 2]! << 16) | (b[off + 3]! << 24)) >>> 0;
}

function putU32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

function putU16(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
}

function cstr(b: Uint8Array, off: number, len: number): string {
  const s = b.subarray(off, Math.min(off + len, b.length));
  const end = s.indexOf(0);
  // Big5/CP950 on the wire (TW client); ASCII decodes identically.
  return new TextDecoder("big5").decode(end === -1 ? s : s.subarray(0, end));
}

function fixed(s: string, len: number): Uint8Array {
  // Big5/CP950 byte-exact (TW client); ASCII identical to TextEncoder.
  return encodeBig5Fixed(s, len);
}

// ---------- S2C builders ----------

export interface ChannelRecord {
  id: number;
  name: string;
  pop: number; // live occupancy (world membership)
  capacity: number;
  minLevel: number;
  maxLevel: number;
  open: number; // 0 → client shows "closed" texture (sub_6321D0 node+66)
}

/**
 * S2C 6007 — CHANNEL LIST (RE 2026-12-16: sub_6181C0 → sub_6321D0 fills
 * the ChannelList popup; NOT a user list — node fields are name/level-band/
 * occupancy-bar).  Layout: [u32 tab][u32 n][n × 78 B], record =
 * `[u32 id][41B name][u32 pop][u32 cap][u32 minLv][u32 maxLv][u16][u8 open]
 *  [u8][u8][u32][u32][u32]` (packed stream; sub_6321D0 Src walk).
 * `tab` (former "v16") is echoed from C2S 6008 u32 / last requested tab —
 * the client renders only when it matches the open list tab (sub_633330).
 */
export function build6007(tab: number, channels: ChannelRecord[]): Uint8Array {
  const out = new Uint8Array(8 + 78 * channels.length);
  putU32(out, 0, tab >>> 0);
  putU32(out, 4, channels.length);
  let o = 8;
  for (const c of channels) {
    putU32(out, o, c.id >>> 0);
    out.set(fixed(c.name, 41), o + 4);
    putU32(out, o + 45, c.pop >>> 0);
    putU32(out, o + 49, c.capacity >>> 0);
    putU32(out, o + 53, c.minLevel >>> 0);
    putU32(out, o + 57, c.maxLevel >>> 0);
    // u16 @61 + u8 @64/@65 + u32 @66/@70/@74: semantics UNVERIFIED-0
    out[o + 63] = c.open & 0xff;
    o += 78;
  }
  return out;
}

/** S2C 15402 — enter-channel result (sub_6317E0): [u32 status]; 0 = ok. */
export function build15402Status(status: number): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, status >>> 0);
  return out;
}

/** S2C 3002 case0 — reset/filter (sub_709E00). */
export function build3002Reset(listSel: number, subtype: number): Uint8Array {
  const out = new Uint8Array(12);
  putU32(out, 0, listSel >>> 0);
  putU32(out, 4, 0);
  putU32(out, 8, subtype >>> 0);
  return out;
}

export interface RoomRecord {
  id: number;
  name: string;
  players: { accountId: number; slot: number }[]; // n ≤ …,10B each
  maxPlayers?: number;
  status?: number;
}

/**
 * S2C 3002 case1 — one room record (sub_709E00 parse: 91 + 10n from @8).
 * Stream fields: [u32 type][33B name][17B][u32 id][u32 subcount][u32 max?]
 * [u32 status][u32][u8][u32][u32][u32][u16][u16] + n×{u32,u16,u32}.
 */
export function build3002Room(listSel: number, room: RoomRecord): Uint8Array {
  const n = room.players.length;
  const out = new Uint8Array(8 + 91 + 10 * n);
  putU32(out, 0, listSel >>> 0);
  putU32(out, 4, 1); // case1
  let r = 8;
  putU32(out, r, 0); // record type
  out.set(fixed(room.name, 33), r + 4);
  // 17B blob @r+37 stays zero
  putU32(out, r + 54, room.id >>> 0);
  putU32(out, r + 58, n);
  putU32(out, r + 62, room.maxPlayers ?? 8);
  putU32(out, r + 66, room.status ?? 0);
  // u32@70, u8@74, u32@75/79/83, u16@87/89 stay zero
  let s = r + 91;
  for (const p of room.players) {
    putU32(out, s, p.accountId >>> 0);
    putU16(out, s + 4, p.slot & 0xffff);
    putU32(out, s + 6, 0);
    s += 10;
  }
  return out;
}

/** S2C 4002/8008 — status envelope (sub_81AE40). */
export function buildStatus(status: number): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, status >>> 0);
  return out;
}

/** S2C 4006 — join cue; second15B must equal the client's char name (sub_8306A0). */
export function build4006(field1: string, ownCharName: string): Uint8Array {
  const out = new Uint8Array(30);
  out.set(fixed(field1, 15), 0);
  out.set(fixed(ownCharName, 15), 15);
  return out;
}

/** S2C 8010 — room-enter cue [u32 roomId][33B name][31B] (sub_8350E0). */
export function build8010(roomId: number, roomName: string): Uint8Array {
  const out = new Uint8Array(68);
  putU32(out, 0, roomId >>> 0);
  out.set(fixed(roomName, 33), 4);
  // 31B tail zero
  return out;
}

/** S2C 5002 — chat broadcast (sub_819DD0). type: 0/1/3 general, 2 club, 3 room, 4 team, 9 alarm. */
export function build5002(type: number, sender: string, text: string): Uint8Array {
  const tb = new TextEncoder().encode(text.slice(0, 1023));
  const out = new Uint8Array(4 + 1 + 15 + 4 + tb.length + 1);
  putU32(out, 0, type >>> 0);
  out[4] = 0; // flag
  out.set(fixed(sender, 15), 5);
  putU32(out, 20, tb.length + 1); // textlen includes NUL
  out.set(tb, 24);
  out[24 + tb.length] = 0;
  return out;
}

/** S2C 6025 — match-start result [u32 code] (docs/09 §5; 0 = accept). */
export function build6025(code: number): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, code | 0);
  return out;
}

/**
 * S2C 6017 — room user list (RE'd M8e: `sub_813C60` Room / `sub_B0BE80`
 * ObserverSystem / `sub_982800` GamePlayGround all parse the SAME bytes;
 * docs/09 §4). Every layer reads the full t1 record:
 *
 *  t1 ADD   150 B (n=0): `[u32 1][u32 slot@4][15 B name@8][u32 iChief@23]
 *            [u32@27][u16@31][u16@33][u8@35][u8@36][u32×7 @37..61]
 *            [u32 n@65][n×u32 equipIds][u32×4][17 B][u32×6][u32×6]`
 *            → member: slot=+16, iChief=+736, @27=+704, @31=+708, @33=+710,
 *              @35=+700, @36=+701, @37=+684 … @61=+32 (team), n ids → equip
 *              list, tail → +904..+996 / +952 (17 B) / +48 / +696.
 *  t3 DEL   23 B: `[u32 3][u32 slot][15 B name]` — removes member + actor.
 *  t4 CLEAR  8 B: `[u32 4][u32 0]` — wipes the whole local member list.
 *
 * `iChief` (member+736) is the value `sub_834880` returns (6025/6047 tails)
 * and is read by send-gate `sub_A3AD00` — lobby sends **0** (in-match
 * TeamMemberInfo iChief=1 flow not yet implemented; t1 leaves member+20=0
 * so the gate's id-match never fires).
 */
export function build6017Type1(slot: number, name: string, iChief = 0): Uint8Array {
  const out = new Uint8Array(150);
  putU32(out, 0, 1); // type ADD
  putU32(out, 4, slot >>> 0);
  out.set(fixed(name, 15), 8);
  putU32(out, 23, iChief >>> 0); // → member+736 "iChief"
  // 27..64 stay 0 (+704/+708/+710/+700/+701/+684/+976/+692/+688/+24/+28/+32)
  putU32(out, 65, 0); // n = 0 equipment ids (default avatar)
  // 69..149 stay 0 ([226..229], 17 B sub, [232..237], [12],[174],[230..231],
  // [248..249])
  return out;
}

export function build6017Type3(slot: number, name: string): Uint8Array {
  const out = new Uint8Array(23);
  putU32(out, 0, 3); // type DELETE
  putU32(out, 4, slot >>> 0);
  out.set(fixed(name, 15), 8);
  return out;
}

export function build6017Type4(): Uint8Array {
  const out = new Uint8Array(8);
  putU32(out, 0, 4); // type CLEAR-ALL
  return out;
}

/**
 * S2C 6009 code0 (39 B): [u32 0][15B name][16B sub][u32 v101].
 * code0 = store (name, v101) + UI refresh on both readers
 * (sub_61FB00 Channel layer / sub_A72440 Logic) — no record, no popup.
 * Used as the reply to C2S 6008 (channel-list tab) and 6010 (entrance).
 */
/** S2C 6009 code0 — RE sub_61FB00 @280990 (2026-12-17):
 *  `[u32 0][15B tail@4][16B head@19][u32 port@35]` — the client composes
 *  `Source = [16B head][15B tail]` and strcpy's it into **profile+596 =
 *  reconnect hostname** (gethostbyname in sub_620760, triggered only by
 *  S2C 6082 disconnect-reconnect); port@35 → **profile+852 = reconnect
 *  port**. The old charName-in-tail reading was wrong: tail@4 is the
 *  hostname SPLIT (head ≤16 B NUL-terminated, tail continues to 31 B),
 *  and with an empty head strcpy stops at byte0 anyway. */
export function build6009Code0(host = "", port = 0): Uint8Array {
  const out = new Uint8Array(39);
  const hb = fixed(host, 31); // NUL-padded, ≤31 B (16 head + 15 tail)
  out.set(hb.subarray(16, 31), 4); // tail → Source[16..30]
  out.set(hb.subarray(0, 16), 19); // head → Source[0..15]
  putU32(out, 35, port >>> 0); // profile+852 reconnect port
  return out;
}

/**
 * S2C 6009 non-code0 (4 B `[i32 status]` only — no address block; the
 * popup is derived CLIENT-side from the value via sub_61FB00's table).
 * −23 → T_MSG_MATCH_018 「等級不符合，無法進入該頻道。」 = the RE'd
 * channel-enter REJECT signal (docs/09 6010 row; the same text the
 * client's own local gate shows on 15402 status≠0).
 */
export function build6009Status(status: number): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, status | 0);
  return out;
}

/**
 * S2C 6011 type1 n=0 (87 B) — reader sub_70D5E0 offsets:
 * [u32 1][4×u32 dead][15B name@20][u32 Lv@35][u32@39→+4436][u32@43→+4248]
 * [u32@47→+4252][u32@51→+3912 points][u32@55→+3916 game money][u32@59→+4256]
 * [u32@63→+4072][u32@67→+4076][u16 dead@71][u16@73→+4268][u32 n@75]
 * [n×u32 id][u32 tail@79][u32 tail@83] → 87 + 4n.
 * name → profile+4057, Lv → +4236, money slots → profile+3912/+3916 (the
 * same counters 15012 reward type1/type2 accumulate). @39/@43/@47/@59/@63/
 * @67/@73 semantics UNVERIFIED-0 → 0.
 */
export function build6011Type1(
  name: string,
  level = 0,
  points = 0,
  gameMoney = 0,
): Uint8Array {
  const out = new Uint8Array(87);
  putU32(out, 0, 1); // type == 1 gate
  out.set(fixed(name, 15), 20);
  putU32(out, 35, level >>> 0); // → profile+4236 (Lv display)
  putU32(out, 51, points >>> 0); // → profile+3912 (點數)
  putU32(out, 55, gameMoney >>> 0); // → profile+3916 (遊戲貨幣)
  putU32(out, 75, 0); // n = 0 — empty feature list (unresolved ids skipped)
  return out;
}

// ---------- C2S parsers ----------

export interface Req6006 {
  u1: number;
  u2: number;
  type: number;
}

export function parse6006(body: Uint8Array): Req6006 {
  return { u1: u32(body, 0), u2: u32(body, 4), type: body.length > 8 ? body[8]! : 0 };
}

export interface Req3001 {
  listSel: number;
  state: number;
}

export function parse3001(body: Uint8Array): Req3001 {
  return { listSel: u32(body, 0), state: u32(body, 4) };
}

export interface Req8019 {
  name: string;
  flag: number; // @50
  stageIds: number[];
  tail: number; // optional u32 (a6, often -1)
}

export function parse8019(body: Uint8Array): Req8019 {
  const n = body.length >= 53 ? body[51]! | (body[52]! << 8) : 0;
  const maxN = Math.max(0, Math.floor((body.length - 54) / 2));
  const cnt = Math.min(n, maxN);
  const stageIds: number[] = [];
  for (let i = 0; i < cnt; i++) {
    const o = 54 + 2 * i;
    stageIds.push(body[o]! | (body[o + 1]! << 8));
  }
  let tail = 0;
  const tailOff = 54 + 2 * cnt;
  if (body.length >= tailOff + 4) tail = u32(body, tailOff);
  return {
    name: cstr(body, 0, 33),
    flag: body.length > 50 ? body[50]! : 0,
    stageIds,
    tail,
  };
}

/** C2S 8005 — join by room id: simple [u32 0][u32 roomId] (sub_712AE0 else-branch). */
export interface Req8005 {
  /** 0 = join by id, 1 = quick-join (M6 RE of sub_712AE0). */
  mode: number;
  roomId: number;
}

/**
 * C2S 8005 — sub_712AE0 (M6-corrected):
 *  - mode0 join: `[u32 0][u32 roomId]` (8 B); ≥12 B `[u32 x][u32 id][u32 y]`
 *    channel variant (sub_645C50 sends x=0 → same first branch).
 *  - mode1 quick-join: `[u32 1]` (4 B, plain) or `[u32 1][10 B packed]`
 *    (dword_11B6A84≠0: `[u8 ch][u32][u32][u8 a3]`).
 *  NOTE: mode1 is quick-join (quickjoin/quickstart buttons) — NOT leave-room;
 *  leave-room is C2S 8007 `[u32 0]` (sub_8124F0/sub_5E10A0).
 */
export function parse8005(body: Uint8Array): Req8005 | null {
  if (body.length >= 4) {
    const mode = u32(body, 0);
    if (mode === 0 && body.length >= 8) return { mode: 0, roomId: u32(body, 4) };
    if (mode === 1) return { mode: 1, roomId: 0 };
    if (body.length >= 12) return { mode: 0, roomId: u32(body, 4) };
  }
  return null;
}

/** C2S 4003 — [u32 state][15B player name] (invite/join-by-name, sub_825E40). */
export function parse4003(body: Uint8Array): { state: number; name: string } {
  return { state: u32(body, 0), name: cstr(body, 4, 15) };
}

/** C2S 4005 — [15B player name] (join that player's room, sub_830090). */
export function parse4005(body: Uint8Array): string {
  return cstr(body, 0, 15);
}

export interface Req5001 {
  chatType: number;
  text: string;
}

/** C2S 5001 — [u32 type][u32 len][text len+1]; optional15B block between (sub_5E8D70). */
export function parse5001(body: Uint8Array): Req5001 {
  const chatType = u32(body, 0);
  // layout A: type, len, text
  const lenA = u32(body, 4);
  if (8 + lenA <= body.length && lenA <= 1025) {
    const text = cstr(body, 8, lenA);
    if (body.length === 8 + lenA || body.length === 9 + lenA) return { chatType, text };
  }
  // layout B: type,15B block, len, text
  const lenB = u32(body, 19);
  if (23 + lenB <= body.length && lenB <= 1025) {
    return { chatType, text: cstr(body, 23, lenB) };
  }
  // fallback: everything after the type as text
  return { chatType, text: cstr(body, 4, body.length - 4) };
}

/** C2S 5031 — whisper [15B charname][101B text][u32 target] (sub_5E8BC0). */
export function parse5031(body: Uint8Array): { name: string; text: string; target: number } {
  return { name: cstr(body, 0, 15), text: cstr(body, 15, 101), target: u32(body, 116) };
}

export interface StageHandshake {
  loginId: string;
  charName: string;
  password: string;
  token: string;
}

/** Parse C2S 1003 (246 B) / 1023 (230 B) — docs/09 §2 prefix P(205). */
export function parseStageHandshake(op: number, body: Uint8Array): StageHandshake {
  if (body.length < 205) throw new Error(`${op} too short: ${body.length}`);
  const magic = cstr(body, 188, 16);
  if (magic !== STAGE_MAGIC) throw new Error(`${op} bad magic ${JSON.stringify(magic)}`);
  const tokenOff = op === 1003 ? 225 : 209; // P+16B IP+u32 / P+u32
  return {
    loginId: cstr(body, 0, 41),
    charName: cstr(body, 70, 15),
    password: cstr(body, 85, 33),
    token: tokenOff + 21 <= body.length ? cstr(body, tokenOff, 21) : "",
  };
}
