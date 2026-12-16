/**
 * Reference CLIENT codec for tests — docs/02 §4.1 (client encode / C2S) and
 * §4.2 (client decode / S2C). Independent of src/net/coder.ts so round-trips
 * exercise two code paths; correctness vs the decompile is anchored by the
 * Python-generated KAT fixtures (tools/gen_kat.py).
 */

const M8 = 0xff;
const M16 = 0xffff;
const M32 = 0xffffffff;

function u32(x: number): number {
  return x >>> 0;
}

function readU32LE(b: Uint8Array, i: number): number {
  return (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24)) >>> 0;
}

function writeU32LE(b: Uint8Array, i: number, v: number): void {
  b[i] = v & M8;
  b[i + 1] = (v >>> 8) & M8;
  b[i + 2] = (v >>> 16) & M8;
  b[i + 3] = (v >>> 24) & M8;
}

export class ClientCodec {
  private readonly K: number;
  // encode side (§4.1)
  private encCounter: number;
  private k92: number;
  private k94: number;
  private k100: number;
  private k104: number;
  private s248 = 5;
  private s250 = 1;
  private s252 = 9;
  private s264 = 1023;
  // decode side (§4.2)
  private decCounter: number;
  private k116: number;
  private k118: number;
  private k120: number;
  private k132: number;
  private s268 = 31;
  private s270 = 12;
  private s276 = 3;
  private s280 = 11;

  constructor(skey: number, ckey: number) {
    const K = u32(skey ^ ckey);
    const V = u32(K ^ 0xaaaaaaaa);
    const W = u32(K ^ 0x55555555);
    this.K = K;
    this.encCounter = u32((K & 0xfff) ^ 0xccc);
    this.k92 = (V >>> 5) & M8;
    this.k94 = (V >>> 9) & M16;
    this.k100 = (V >>> 17) & M8;
    this.k104 = u32(((ckey >>> 21) | (V << 11)) & M32);
    this.decCounter = K & 0xfff;
    this.k116 = (W >>> 3) & M8;
    this.k118 = (W >>> 7) & M16;
    this.k120 = (W >>> 2) & M8;
    this.k132 = u32(((skey >>> 5) | (W << 27)) & M32);
  }

  /** Client ENCODE — docs/02 §4.1 (what the server must decode). */
  encodeC2S(op: number, payload: Uint8Array): Uint8Array {
    const n = payload.length;
    this.encCounter = u32(this.encCounter + 1);
    const tag = u32(this.K ^ this.encCounter);
    const opX = (op ^ this.k94) & M16;
    const lenX = (n ^ this.k94) & M16;
    const out = new Uint8Array(8 + n);
    out[0] = tag & M8;
    out[1] = opX & M8;
    out[2] = (tag >>> 16) & M8;
    out[3] = (tag >>> 8) & M8;
    out[4] = lenX & M8;
    out[5] = (tag >>> 24) & M8;
    out[6] = (opX >>> 8) & M8;
    out[7] = (lenX >>> 8) & M8;
    out.set(payload, 8);
    const body = out.subarray(8);
    let i = 0;
    while (i + 8 <= n) {
      writeU32LE(body, i, readU32LE(body, i) ^ this.k104);
      writeU32LE(body, i + 4, readU32LE(body, i + 4) ^ this.k104);
      i += 8;
    }
    const r = n - i;
    if (r === 1) body[i] = body[i]! ^ (this.k92 & M8);
    else if (r === 2) {
      const w = (body[i]! | (body[i + 1]! << 8)) ^ this.k94;
      body[i] = w & M8;
      body[i + 1] = (w >>> 8) & M8;
    } else if (r === 3) {
      const w = (body[i]! | (body[i + 1]! << 8)) ^ this.k94;
      body[i] = w & M8;
      body[i + 1] = (w >>> 8) & M8;
      body[i + 2] = body[i + 2]! ^ (this.k100 & M8);
    }
    this.k92 = (this.k92 + this.s248) & M8;
    this.s248 = (this.s248 + 1) & M8;
    this.k94 = (this.k94 + this.s250) & M16;
    this.s250 = (this.s250 + 1) & M16;
    this.k100 = (this.k100 + this.s252) & M8;
    this.s252 = (this.s252 + 1) & M8;
    this.k104 = u32(this.k104 + this.s264);
    this.s264 = u32(this.s264 + 1);
    return out;
  }

  /** Peek the payload length of an S2C frame without advancing state (§4.2). */
  peekLen(wire: Uint8Array): number {
    if (wire.length < 8) throw new Error("short");
    return (this.k118 ^ (wire[2]! | (wire[4]! << 8))) & 0xffff;
  }

  /** Client DECODE — docs/02 §4.2 (what the server must produce). */
  decodeS2C(wire: Uint8Array): { op: number; payload: Uint8Array } {
    const h = wire;
    const len = (this.k118 ^ (h[2]! | (h[4]! << 8))) & M16;
    if (wire.length !== 8 + len) throw new Error(`bad len ${len} vs frame ${wire.length}`);
    const tag = (h[3]! | (h[7]! << 8) | (h[1]! << 16) | (h[5]! << 24)) >>> 0;
    this.decCounter = u32(this.decCounter + 1);
    if (tag !== u32(this.K ^ this.decCounter)) throw new Error("client: tag mismatch");
    const op = (this.k118 ^ (h[6]! | (h[0]! << 8))) & M16;
    const payload = wire.slice(8);
    const n = payload.length;
    let i = 0;
    while (i + 8 <= n) {
      writeU32LE(payload, i, readU32LE(payload, i) ^ this.k132);
      writeU32LE(payload, i + 4, readU32LE(payload, i + 4) ^ this.k132);
      i += 8;
    }
    const r = n - i;
    if (r === 1) payload[i] = payload[i]! ^ (this.k116 & M8);
    else if (r === 2) {
      const w = (payload[i]! | (payload[i + 1]! << 8)) ^ this.k118;
      payload[i] = w & M8;
      payload[i + 1] = (w >>> 8) & M8;
    } else if (r === 3) {
      const w = (payload[i]! | (payload[i + 1]! << 8)) ^ this.k118;
      payload[i] = w & M8;
      payload[i + 1] = (w >>> 8) & M8;
      payload[i + 2] = payload[i + 2]! ^ (this.k120 & M8);
    }
    this.k116 = (this.k116 + this.s268) & M8;
    this.s268 = (this.s268 + 1) & M8;
    this.k118 = (this.k118 + this.s270) & M16;
    this.s270 = (this.s270 + 1) & M16;
    this.k120 = (this.k120 + this.s276) & M8;
    this.s276 = (this.s276 + 1) & M8;
    this.k132 = u32(this.k132 + this.s280);
    this.s280 = u32(this.s280 + 1);
    return { op, payload };
  }
}
