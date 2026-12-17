/**
 * M4 match-start + connection-B + inner packet codecs.
 *
 * S2C (conn-A, match start — RE 2026-12-16):
 *  - 8014 [u32 code][u32][u32][u32][u32 time]  (sub_834A90: 0=accept → sub_8C1980,
 *    −1..−6 → T_TOUR_ERROR popups, −4 uses time as H:H:M:S)
 *  - 8024 [u32 slotCount][u32 roomId][33B name][17B sub][u32 flag]
 *         [5 × (u16 stage, u16 stage+10)]  = 82 B fixed (sub_8132F0, loop i<5)
 *  - 8066 [u32 type][u32 sys20][u32 sys24][16B ip][u16 port][u32 extra] = 34 B
 *    type 0 → profile+6744=1, observer sys[5]=sys20, sys[6]=sys24,
 *    host@+32, port, profile+4756=extra (sub_709670) — THE conn-B address;
 *    type −1..−3/−20/−21 → error messages
 *  - 8070 [u32 code]  (sub_B0DE60: 0 → observer go commands; ≠0 → error cmd)
 *
 * Connection B (docs/04): same pkt10/11/12 handshake; C2S 9002 [u32 sys20]
 * [u32 sys24] echoes the 8066 ids → bind player; S2C 9006 relay-enable;
 * C2S 9004 [u8 flag][u32 tick][inner] → fan-out S2C 9005 [u8 flag]
 * [u32 servertick(ms)][inner]; C2S 9009 keepalive.
 *
 * Inner (docs/05 §1): [u8 chk=Σ bytes[1..bodyLen+4]][u16 op LE]
 * [u16 bodyLen LE][body]; total = bodyLen+5, cap 0x4000.
 */

import { encodeBig5Fixed } from "./big5";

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

function fixed(s: string, len: number): Uint8Array {
  // Big5/CP950 byte-exact (TW client); ASCII identical to TextEncoder.
  return encodeBig5Fixed(s, len);
}

// ---------- match-start S2C ----------

export function build8014(code: number, a = 0, b = 0, c = 0, time = 0): Uint8Array {
  const out = new Uint8Array(20);
  putU32(out, 0, code | 0);
  putU32(out, 4, a >>> 0);
  putU32(out, 8, b >>> 0);
  putU32(out, 12, c >>> 0);
  putU32(out, 16, time >>> 0);
  return out;
}

/** S2C 8024 — room record for loading (5 stage pairs, fixed 82 B). */
export function build8024(stageIds: number[], roomId: number, roomName: string): Uint8Array {
  const out = new Uint8Array(82);
  const n = Math.min(stageIds.length, 5);
  putU32(out, 0, n);
  putU32(out, 4, roomId >>> 0);
  out.set(fixed(roomName, 33), 8);
  // 17B sub @41 zero; u32 flag @58 zero
  for (let i = 0; i < n; i++) {
    const s = stageIds[i]! & 0xffff;
    putU16(out, 62 + 4 * i, s);
    putU16(out, 64 + 4 * i, (s + 10) & 0xffff); // observed pairs (0,10)/(1,11)…
  }
  return out;
}

/** S2C 8066 — conn-B address (type 0 arms profile+6744). */
export function build8066(
  type: number,
  sys20: number,
  sys24: number,
  ip: string,
  port: number,
  extra = 0,
): Uint8Array {
  const out = new Uint8Array(34);
  putU32(out, 0, type | 0);
  putU32(out, 4, sys20 >>> 0);
  putU32(out, 8, sys24 >>> 0);
  out.set(fixed(ip, 16), 12);
  putU16(out, 28, port & 0xffff);
  putU32(out, 30, extra >>> 0);
  return out;
}

/** S2C 8070 — observer go / error (sub_B0DE60). */
export function build8070(code: number): Uint8Array {
  const out = new Uint8Array(4);
  putU32(out, 0, code | 0);
  return out;
}

/** S2C 8064 — game end → result screen (M6 RE: sub_A2C910 "GameENDPacket",
 * Logic-pump dispatched alongside 8107/8280/8405/7013; body unused client-side).
 * 8107 = return-to-lobby end (clears profile+4824, the 8007-vs-4001 gate),
 * 8280 = error end (+T_MSG_NET_045), 8405 = tournament end. We send plain 8064. */
export function build8064(): Uint8Array {
  return new Uint8Array(0);
}

/** S2C 8725 — match system type (M7b RE: sub_5EE440 @258054, dispatch case
 * 0x2215): [u8 system] → profile+5308. 0 = time system (T_MSG_TIMESYSTEM),
 * 1 = score system (T_MSG_SCORESYSTEM). Consumed by game init fn00A452F0. */
export function build8725(system: number): Uint8Array {
  return new Uint8Array([system & 0xff]);
}

/** S2C 8727 — match config (M7b RE: sub_5EE6F0 @258131, dispatch case 0x2217):
 * body = [u8 a][u32 b] with the u32 UNALIGNED at offset 1 (5 B total).
 *   time system (profile+5308 == 0): a → profile+5312, b → profile+5316
 *     = match duration in seconds → game init sets HUD clock (halved on
 *     half-court profile+4760 == 2);
 *   score system (== 1): a → profile+5320 (periods), b → profile+5324
 *     (target score; profile+5328 = b / 2 derived client-side). */
export function build8727time(seconds: number): Uint8Array {
  const out = new Uint8Array(5);
  out[0] = 0;
  out[1] = seconds & 0xff;
  out[2] = (seconds >>> 8) & 0xff;
  out[3] = (seconds >>> 16) & 0xff;
  out[4] = (seconds >>> 24) & 0xff;
  return out;
}

/** S2C 8727 score-system variant: [u8 periods][u32 target] (unaligned). */
export function build8727score(periods: number, target: number): Uint8Array {
  const out = new Uint8Array(5);
  out[0] = periods & 0xff;
  out[1] = target & 0xff;
  out[2] = (target >>> 8) & 0xff;
  out[3] = (target >>> 16) & 0xff;
  out[4] = (target >>> 24) & 0xff;
  return out;
}

// ---------- inner packets (docs/05 §1) ----------

export const INNER_MAX = 0x4000;

export function innerChecksum(bytes: Uint8Array, bodyLen: number): number {
  let sum = 0;
  for (let i = 1; i < bodyLen + 5 && i < bytes.length; i++) sum = (sum + bytes[i]!) & 0xff;
  return sum;
}

export function buildInner(op: number, body: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (body.length + 5 > INNER_MAX) throw new Error(`inner too large: ${body.length}`);
  const out = new Uint8Array(5 + body.length);
  putU16(out, 1, op & 0xffff);
  putU16(out, 3, body.length);
  out.set(body, 5);
  out[0] = innerChecksum(out, body.length);
  return out;
}

export interface InnerPacket {
  op: number;
  body: Uint8Array;
}

/** Parse + verify an inner packet; throws on size/checksum mismatch. */
export function parseInner(bytes: Uint8Array): InnerPacket {
  if (bytes.length < 5) throw new Error("inner short");
  const bodyLen = bytes[3]! | (bytes[4]! << 8);
  if (bodyLen + 5 !== bytes.length || bytes.length > INNER_MAX) {
    throw new Error(`inner size mismatch: ${bytes.length} vs ${bodyLen + 5}`);
  }
  const chk = innerChecksum(bytes, bodyLen);
  if (chk !== bytes[0]) throw new Error(`inner checksum ${bytes[0]} != ${chk}`);
  return { op: bytes[1]! | (bytes[2]! << 8), body: bytes.subarray(5) };
}

// ---------- connection B framing ----------

/** C2S 9004 → {flag, tick, inner}. */
export function parse9004(body: Uint8Array): { flag: number; tick: number; inner: Uint8Array } {
  if (body.length < 5) throw new Error(`9004 short: ${body.length}`);
  return { flag: body[0]!, tick: u32(body, 1), inner: body.subarray(5) };
}

/** S2C 9005 = [u8 flag][u32 servertick][inner]. */
export function build9005(flag: number, servertick: number, inner: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + inner.length);
  out[0] = flag & 0xff;
  putU32(out, 1, servertick >>> 0);
  out.set(inner, 5);
  return out;
}

/** C2S 9002 = [u32 sys20][u32 sys24]. */
export function parse9002(body: Uint8Array): { sys20: number; sys24: number } {
  if (body.length < 8) throw new Error(`9002 short: ${body.length}`);
  return { sys20: u32(body, 0), sys24: u32(body, 4) };
}

/** Random session id pair for 8066/9002 binding. */
export function newSysIds(): { sys20: number; sys24: number } {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return {
    sys20: (b[0]! | (b[1]! << 8) | (b[2]! << 16) | (b[3]! << 24)) >>> 0,
    sys24: (b[4]! | (b[5]! << 8) | (b[6]! << 16) | (b[7]! << 24)) >>> 0,
  };
}
