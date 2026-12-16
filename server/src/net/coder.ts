/**
 * CTCPPacketCoder — byte-exact port of docs/02-transport.md §3–§4.
 *
 * Two independent per-direction states:
 *  - RxState decodes C2S frames using the client's ENCODE algorithm (§4.1);
 *    its init mirrors the client's encode state.
 *  - TxState encodes S2C frames using the client's DECODE algorithm (§4.2);
 *    its init mirrors the client's decode state.
 *
 * All arithmetic wraps like the C original: u8 &0xFF, u16 &0xFFFF, u32 >>>0.
 */

const M8 = 0xff;
const M16 = 0xffff;
const M32 = 0xffffffff;

/** pkt11 magic constants (docs/02 §2, sub_5C8D60). */
export const PKT11_SKEY_MAGIC = 0x453a2cb9;
export const PKT11_CKEY_MAGIC = 0x177e8a32;

export interface FrameHeader {
  op: number;
  len: number;
}

/** Decode-C2S state — mirrors the client's ENCODE state (V-derived). */
export class RxState {
  readonly K: number;
  readonly V: number;
  counter: number; // encodeCounter init: (K & 0xFFF) ^ 0xCCC
  k92: number;
  k94: number;
  k100: number;
  k104: number;
  s248: number;
  s250: number;
  s252: number;
  s264: number;

  constructor(skey: number, ckey: number) {
    const K = (skey ^ ckey) >>> 0;
    const V = (K ^ 0xaaaaaaaa) >>> 0;
    this.K = K;
    this.V = V;
    this.counter = ((K & 0xfff) ^ 0xccc) >>> 0;
    this.k92 = (V >>> 5) & M8;
    this.k94 = (V >>> 9) & M16;
    this.k100 = (V >>> 17) & M8;
    this.k104 = ((ckey >>> 21) | (V << 11)) >>> 0; // NOTE: `>>>0` last — `&0xFFFFFFFF` would re-sign
    this.s248 = 5;
    this.s250 = 1;
    this.s252 = 9;
    this.s264 = 1023;
  }

  /**
   * Decrypt one C2S frame in place (header + payload, docs/02 §4.1).
   * Returns the recovered {op, len}; throws on tag mismatch.
   */
  decodeFrame(frame: Uint8Array): FrameHeader {
    if (frame.length < 8) throw new Error("frame too short");
    const h = frame;
    const tag = (h[0]! | (h[3]! << 8) | (h[2]! << 16) | (h[5]! << 24)) >>> 0;
    this.counter = (this.counter + 1) >>> 0;
    if (tag !== ((this.K ^ this.counter) >>> 0)) {
      throw new Error(`tag mismatch: got ${tag}, want ${((this.K ^ this.counter) >>> 0)}`);
    }
    const opX = h[1]! | (h[6]! << 8);
    const lenX = h[4]! | (h[7]! << 8);
    const op = (opX ^ this.k94) & M16;
    const len = (lenX ^ this.k94) & M16;
    if (frame.length !== 8 + len) {
      throw new Error(`length mismatch: header says ${len}, frame has ${frame.length - 8}`);
    }
    const payload = frame.subarray(8);
    const n = payload.length;
    let i = 0;
    while (i + 8 <= n) {
      const w0 = readU32LE(payload, i) ^ this.k104;
      const w1 = readU32LE(payload, i + 4) ^ this.k104;
      writeU32LE(payload, i, w0);
      writeU32LE(payload, i + 4, w1);
      i += 8;
    }
    const r = n - i;
    if (r === 1) {
      payload[i] = payload[i]! ^ (this.k92 & M8);
    } else if (r === 2) {
      const w = (payload[i]! | (payload[i + 1]! << 8)) ^ this.k94;
      payload[i] = w & M8;
      payload[i + 1] = (w >>> 8) & M8;
    } else if (r === 3) {
      const w = (payload[i]! | (payload[i + 1]! << 8)) ^ this.k94;
      payload[i] = w & M8;
      payload[i + 1] = (w >>> 8) & M8;
      payload[i + 2] = payload[i + 2]! ^ (this.k100 & M8);
    }
    // advance (post-increment semantics, wrap per field width)
    this.k92 = (this.k92 + this.s248) & M8;
    this.s248 = (this.s248 + 1) & M8;
    this.k94 = (this.k94 + this.s250) & M16;
    this.s250 = (this.s250 + 1) & M16;
    this.k100 = (this.k100 + this.s252) & M8;
    this.s252 = (this.s252 + 1) & M8;
    this.k104 = (this.k104 + this.s264) >>> 0;
    this.s264 = (this.s264 + 1) >>> 0;
    return { op, len };
  }
}

/** Encode-S2C state — mirrors the client's DECODE state (W-derived). */
export class TxState {
  readonly K: number;
  readonly W: number;
  counter: number; // decodeCounter init: K & 0xFFF
  k116: number;
  k118: number;
  k120: number;
  k132: number;
  s268: number;
  s270: number;
  s276: number;
  s280: number;

  constructor(skey: number, ckey: number) {
    const K = (skey ^ ckey) >>> 0;
    const W = (K ^ 0x55555555) >>> 0;
    this.K = K;
    this.W = W;
    this.counter = K & 0xfff;
    this.k116 = (W >>> 3) & M8;
    this.k118 = (W >>> 7) & M16;
    this.k120 = (W >>> 2) & M8;
    this.k132 = ((skey >>> 5) | (W << 27)) >>> 0;
    this.s268 = 31;
    this.s270 = 12;
    this.s276 = 3;
    this.s280 = 11;
  }

  /** Encrypt one S2C frame (docs/02 §4.2), returns a fresh buffer. */
  encodeFrame(op: number, payload: Uint8Array): Uint8Array {
    const n = payload.length;
    this.counter = (this.counter + 1) >>> 0;
    const tag = (this.K ^ this.counter) >>> 0;
    const ox = (op ^ this.k118) & M16;
    const lx = (n ^ this.k118) & M16;
    const out = new Uint8Array(8 + n);
    out[0] = (ox >>> 8) & M8;
    out[1] = (tag >>> 16) & M8;
    out[2] = lx & M8;
    out[3] = tag & M8;
    out[4] = (lx >>> 8) & M8;
    out[5] = (tag >>> 24) & M8;
    out[6] = ox & M8;
    out[7] = (tag >>> 8) & M8;
    out.set(payload, 8);
    const body = out.subarray(8);
    let i = 0;
    while (i + 8 <= n) {
      const w0 = readU32LE(body, i) ^ this.k132;
      const w1 = readU32LE(body, i + 4) ^ this.k132;
      writeU32LE(body, i, w0);
      writeU32LE(body, i + 4, w1);
      i += 8;
    }
    const r = n - i;
    if (r === 1) {
      body[i] = body[i]! ^ (this.k116 & M8);
    } else if (r === 2) {
      const w = (body[i]! | (body[i + 1]! << 8)) ^ this.k118;
      body[i] = w & M8;
      body[i + 1] = (w >>> 8) & M8;
    } else if (r === 3) {
      const w = (body[i]! | (body[i + 1]! << 8)) ^ this.k118;
      body[i] = w & M8;
      body[i + 1] = (w >>> 8) & M8;
      body[i + 2] = body[i + 2]! ^ (this.k120 & M8);
    }
    this.k116 = (this.k116 + this.s268) & M8;
    this.s268 = (this.s268 + 1) & M8;
    this.k118 = (this.k118 + this.s270) & M16;
    this.s270 = (this.s270 + 1) & M16;
    this.k120 = (this.k120 + this.s276) & M8;
    this.s276 = (this.s276 + 1) & M8;
    this.k132 = (this.k132 + this.s280) >>> 0;
    this.s280 = (this.s280 + 1) >>> 0;
    return out;
  }
}

/** Per-connection pair of directional states. */
export class Coder {
  readonly rx: RxState;
  readonly tx: TxState;

  constructor(skey: number, ckey: number) {
    this.rx = new RxState(skey, ckey);
    this.tx = new TxState(skey, ckey);
  }

  decodeFrame(frame: Uint8Array): FrameHeader {
    return this.rx.decodeFrame(frame);
  }

  encodeFrame(op: number, payload: Uint8Array): Uint8Array {
    return this.tx.encodeFrame(op, payload);
  }
}

/** Build pkt11 payload (docs/02 §2): [3..6]=skey^magic, [7..10]=ckey^magic, len ≥16. */
export function buildPkt11Payload(skey: number, ckey: number): Uint8Array {
  const p = new Uint8Array(16);
  writeU32LE(p, 3, (skey ^ PKT11_SKEY_MAGIC) >>> 0);
  writeU32LE(p, 7, (ckey ^ PKT11_CKEY_MAGIC) >>> 0);
  return p;
}

/** Recover {skey, ckey} from a pkt11 payload (len ≥ 11 required by client: ≥16). */
export function parsePkt11Payload(payload: Uint8Array): { skey: number; ckey: number } {
  if (payload.length < 11) throw new Error("pkt11 too short");
  const skey = (readU32LE(payload, 3) ^ PKT11_SKEY_MAGIC) >>> 0;
  const ckey = (readU32LE(payload, 7) ^ PKT11_CKEY_MAGIC) >>> 0;
  return { skey, ckey };
}

export function readU32LE(b: Uint8Array, i: number): number {
  return (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;
}

export function writeU32LE(b: Uint8Array, i: number, v: number): void {
  b[i] = v & M8;
  b[i + 1] = (v >>> 8) & M8;
  b[i + 2] = (v >>> 16) & M8;
  b[i + 3] = (v >>> 24) & M8;
}
